//! Combined bot / VPN / proxy / spoofed-fingerprint scoring for the `/me`
//! endpoint.
//!
//! This module fuses the **server-side** network signals the server collects —
//! passive TCP SYN fingerprint + OS label ([`crate::p0f_fp`]), passive
//! handshake RTT vs. geo-location plausibility ([`crate::geo_rtt`]), reduced
//! path-MTU, and the negotiated HTTP version — with **client-side** signals
//! posted by the browser probe (`botguard-probe.js`): WebRTC IP leak, JS /
//! headless-automation leaks, locale consistency, and FROST's OPFS capability
//! and storage timings (shown, not scored).
//!
//! Design rules:
//!   * Pure functions here; all axum glue lives in `web_service.rs`.
//!   * The server is the only scorer — the client posts raw measurements, never
//!     a score. Nothing the client says is trusted on its own.
//!   * Every individual signal is *weak*. A verdict is a cumulative 0–100 score;
//!     no single client-reported field blocks.
//!
//! ## HTTP/3 seam
//! The "real browsers must speak HTTP/3" rule is gated by [`h3_enabled`]. The
//! runtime flag becomes true only after the in-process quinn listener has
//! successfully bound UDP/443 (see [`crate::h3_server::serve`]). With it on, the origin (a) advertises
//! `Alt-Svc: h3=":443"` so Chrome/Firefox/Edge upgrade and (b) activates
//! [`h3_penalty`]. Because UDP/443 is legitimately blocked on some enterprise and
//! carrier networks, the penalty is a *weak, contributing* signal (it must
//! combine with other tells, never block a browser on its own) and clears the
//! moment the /me request or one of the page's tracked images arrives over h3
//! (without a page token: once the IP made an h3 handshake).

use serde::{Deserialize, Serialize};

use crate::geo_rtt::GeoDb;
use crate::p0f_fp::{ClockClass, P0fFp};
use axum::http::Version;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

/// Runtime health flag for the HTTP/3 enforcement path. Starting with `false`
/// is fail-open: a bind/certificate/startup failure must never make ordinary
/// browsers look suspicious or advertise an endpoint that is not listening.
static H3_READY: AtomicBool = AtomicBool::new(false);

pub fn h3_enabled() -> bool {
    H3_READY.load(Ordering::Acquire)
}

pub(crate) fn set_h3_enabled(ready: bool) {
    H3_READY.store(ready, Ordering::Release);
}

/// Alt-Svc value advertised (only when [`h3_enabled`]) so Chrome/Firefox cache
/// the upgrade and send subsequent requests (e.g. the `/me` XHR) over h3.
pub const ALT_SVC_H3: &str = "h3=\":443\"; ma=86400";

// ===========================================================================
// Client-reported signal schema (posted by botguard-probe.js).
// Every field is optional / defaulted so a partial or hostile body never fails
// to deserialize — missing data simply scores nothing.
// ===========================================================================

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ClientSignals {
    pub ua: Option<String>,
    pub webrtc: WebRtc,
    pub js: JsLeaks,
    pub locale: Locale,
    pub storage: Frost,
    pub screen: Screen,
    pub media: MediaSignals,
    pub interaction: Interaction,
    pub contexts: Contexts,
    /// A live re-scoring request sent after the first verdict (see
    /// `web_service::refuse_verdict_request`).
    pub live: bool,
    pub assets: Assets,
    pub webgl: WebGl,
    pub webgpu: WebGpu,
    pub device: crate::device_ref::DeviceSignals,
    pub fonts: OsFonts,
    /// UA-CH high-entropy values, `architecture:bitness:platformVersion:model`.
    pub uach: String,
    /// `navigator.userAgentData.brands` and its `fullVersionList` as
    /// (brand, major) pairs, at most 8 (see `web_service::ua_ch_js_issue`).
    pub uach_brands: Vec<(String, String)>,
    pub uach_full: Vec<(String, String)>,
    /// Page-load honeypot token echoed by the probe (parsed from the honeypot
    /// `<img>` URLs). Lets the server read the *correct* per-page-load image
    /// fetch count instead of the IP-keyed (last-writer-wins) fallback.
    pub hp_token: Option<String>,
}

/// WebGL GPU identity reported by the probe (`WEBGL_debug_renderer_info`). The
/// renderer string names the actual GPU/driver; software rasterizers
/// (SwiftShader, llvmpipe, Mesa OffScreen) are the hallmark of a headless
/// environment when claimed by a desktop UA, Windows' WARP ("Microsoft Basic
/// Render Driver") that of a Windows without a usable GPU.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebGl {
    /// The probe ran, even if WebGL was unavailable. Missing JSON remains
    /// neutral; an explicitly observed empty renderer can be a weak signal.
    pub reported: bool,
    pub vendor: String,
    pub renderer: String,
    /// GL capability constants (MAX_TEXTURE_SIZE etc.), pipe-joined.
    pub params: String,
    /// The language ANGLE translated a fixed shader into for its backend:
    /// `hlsl`, `msl`, `spirv` or `glsl`; empty when unknown.
    pub shader: String,
    /// UNMASKED_RENDERER answered before the page asked for its extension.
    pub patched: bool,
}

/// The WebGPU adapter the probe was handed for `powerPreference: "low-power"`.
/// Only Dawn's lowercased vendor token and the fallback bit leave the page.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebGpu {
    /// The probe answered within its timeout.
    pub reported: bool,
    /// `navigator.gpu` exists in a secure context.
    pub present: bool,
    /// `requestAdapter` returned an adapter (null on the headless shell and on
    /// machines whose GPU WebGPU does not support).
    pub adapter: bool,
    /// `adapter.info.vendor` (`"apple"`, `"nvidia"`, `"google"`…), empty when
    /// it does not match `^[a-z0-9-]{1,24}$` or is withheld (Brave).
    pub vendor: String,
    /// A software (SwiftShader/WARP) adapter.
    pub fallback: bool,
}

/// Whether any of a few fonts that ship with every install of the OS the
/// page's User-Agent names renders (see [`os_fonts_conflict`]). One bit, from
/// text layout; never a font list.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct OsFonts {
    /// `"windows"` or `"mac"`: the set the probe measured. Empty when it
    /// measured nothing (another OS, Brave, a coarse-only pointer, a forced
    /// font family, an exception, an old probe).
    pub checked: String,
    pub present: bool,
}

/// Honeypot-image load completion ("do you actually render images?"). The page
/// embeds a few cache-busted images; a real browser fetches and fully decodes
/// every one, while many scrapers / headless fetchers / `<img>`-skipping bots
/// load none or only some.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Assets {
    /// Honeypot images placed on the page.
    pub total: u32,
    /// Images that finished loading with a non-zero decoded size.
    pub loaded: u32,
    /// Images that errored / never completed.
    pub failed: u32,
    /// Mean load time (ms) across the loaded images.
    pub avg_ms: f64,
    /// The page was hidden (background tab, prerender) at some point before
    /// the probe reported. Chrome 133+ requests no lazy image while a page is
    /// hidden and only the in-view ones once it is shown; Chrome 132 and older
    /// request every lazy image, the trap too. So the server then does not
    /// require them and gives the lazy trap no points. The claim is the
    /// client's: the relay and the interception collapse ignore it.
    pub page_hidden: bool,
}

/// CSS media features as the engine evaluates them (`matchMedia`), next to the
/// touch APIs. `matchMedia` shares the CSS evaluator, while `screen.*` and
/// `devicePixelRatio` are plain JS properties, so a fingerprint injector that
/// redefines those properties disagrees with the media queries.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MediaSignals {
    pub reported: bool,
    /// Primary pointer: `"coarse" | "fine" | "none"`, empty if unsupported.
    pub pointer: String,
    /// Every pointer kind present (`any-pointer`), e.g. `["coarse", "fine"]`.
    pub any_pointer: Vec<String>,
    /// Primary hover capability: `"hover" | "none"`.
    pub hover: String,
    pub any_hover: bool,
    /// `"ontouchstart" in window`.
    pub touch_events: bool,
    /// `screen.orientation.type`.
    pub orientation: String,
    /// `color-gamut`: `"srgb" | "p3" | "rec2020"`.
    pub gamut: String,
    /// Largest N with `(min-device-width: Npx)` matching; -1 if unsupported.
    pub device_width: i32,
    pub device_height: i32,
    /// `devicePixelRatio` falls inside the CSS `resolution` it is checked
    /// against (±0.01); `None` when the engine supports neither media feature.
    pub dpr_match: Option<bool>,
    /// `navigator.brave` exists. Brave farbles screen values per site.
    pub brave: bool,
}

/// `navigator` as the page sees it and as a dedicated worker sees it. Scripts
/// that rewrite `navigator` in the page (stealth plugins, init scripts, CDP
/// User-Agent overrides, UA-switcher extensions) rarely reach workers, which
/// keep the engine's own values.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Contexts {
    pub reported: bool,
    pub main: NavigatorView,
    /// `None` when the worker could not start or answer in time.
    pub worker: Option<NavigatorView>,
    /// A shared worker's view, Chromium only: no User-Agent override set for
    /// a page reaches it ([`overridden_browser`]). `None` too where there are
    /// no shared workers.
    pub shared: Option<NavigatorView>,
    /// Native getters and objects replaced or imitated by script: `navigator`
    /// getters that are not `[native code]`, are own properties of `navigator`
    /// or answer a foreign receiver; `plugins`/`mimeTypes` lists their native
    /// `length` getter rejects; a script-built `chrome.app`; the input-event
    /// attributes `PointerEvent.pressure` and `UIEvent.sourceCapabilities`
    /// (skipped where the engine lacks them).
    pub non_native: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct NavigatorView {
    pub ua: String,
    pub platform: String,
    pub languages: Vec<String>,
    pub hardware_concurrency: i32,
    pub timezone: String,
    /// The error `Function.prototype.toString.call(null)` throws, or
    /// `"(no error)"`. Empty when the probe predates the field.
    pub to_string_error: String,
    /// The top byte of `Infinity - Infinity` stored as a float32, asked in the
    /// worker only: 255 on x86, 127 on ARM, 0 from an old probe.
    pub nan_byte: u32,
    /// UNMASKED_RENDERER_WEBGL, asked in the dedicated worker only and in
    /// Chromium only; empty where it has no WebGL.
    pub webgl_renderer: String,
    /// Six `'0'`/`'1'` bits from `MediaSource.isTypeSupported`: avc1, vp9,
    /// hev1, mp4a, ogg-opus, av01. Empty on an old probe. Not compared in
    /// [`score_contexts`]: codec-blocking extensions change only the page
    /// (h264ify hides VP9/AV1 there, enhanced-h264ify can also hide H.264). Bit
    /// 4 (audio/ogg;codecs="opus") is 0 in every Chromium, because Ogg is not
    /// an MSE byte stream (Chrome for Testing 155 gives 110101, Chromium 158
    /// 010001). It is kept only so the v21 runtime bucket does not churn. No
    /// rule may read it.
    pub codecs: String,
}

/// How the page was moved and touched, counted by the probe from page start.
/// It is sent with the first `/me` and again, live, whenever it changes in a
/// way that could matter; the server re-scores the whole visit each time.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Interaction {
    pub reported: bool,
    /// Scroll gestures (bursts of scroll events) by the input that started
    /// them: a finger, a wheel, a key, or a mouse button / scrollbar.
    pub scroll_touch: u32,
    pub scroll_wheel: u32,
    pub scroll_key: u32,
    pub scroll_pointer: u32,
    /// Gestures with no input at all before them: a script scrolled the page.
    pub scroll_none: u32,
    /// Pixels moved by those gestures.
    pub scroll_none_px: u32,
    /// Gestures the page itself explains: scroll restoration before any
    /// input, a layout change (scroll anchoring), a scroll-to-top (iOS
    /// status-bar tap). Not evidence.
    pub scroll_other: u32,
    /// `innerHeight` when the probe started, to size `scroll_none_px`.
    pub viewport_height: u32,
    pub touches: u32,
    pub wheel_events: u32,
    /// `pointermove` events from a mouse that actually moved.
    pub mouse_moves: u32,
    /// Input events with `isTrusted === false`, dispatched by a script.
    pub untrusted: u32,
    pub untrusted_types: Vec<String>,
    /// Blink only: `navigator.userActivation.hasBeenActive` turned true while
    /// no trusted key, pointer, touch, click, drag or focus event had reached
    /// the page, which was focused with nothing focused inside it. The probe
    /// abstains when the page started out active or was ever hidden, or when
    /// a scroll or a script-dispatched event came within 400 ms of the flip
    /// with no trusted press after it (key-swallowing keyboard extensions;
    /// automation's click scrolls, then presses). A script evaluated with a user
    /// gesture (Puppeteer's and Playwright's evaluate) does this; mouse moves
    /// and wheel never activate a page.
    pub activation_no_input: bool,
    /// Blink only: trusted primary-button mouse presses with the button down
    /// that reported pressure 0. Mice and touchpads leave the platform force
    /// unknown, which Blink reports as 0.5; DevTools' Input.dispatchMouseEvent
    /// defaults it to 0. Counted only when the press's mousedown (or, with a
    /// cancelled pointerdown, its click) carries `sourceCapabilities`: Blink's
    /// accessibility click (screen readers, voice control) sends the same
    /// pressure-0 pointerdown, but without them.
    pub devtools_presses: u32,
    /// A pen, a tilted pointer or a fractional pressure other than 0.5 was
    /// seen: a device that reports force, so the probe stops counting.
    pub pressure_pointer: bool,
    /// The privacy notice's button pressed by a pointer that jumped onto it
    /// within 150 ms of the notice painting; 0/1, computed in the page. The
    /// press was the page's first trusted input, a mouse after one or two
    /// moves, the last within 5 ms of it, on a fine clock, in a page never
    /// hidden. No timing leaves the page.
    pub fast_consent: u32,
    /// A driver's click marker reached the page: an element added straight to
    /// `<body>` (they put a `<div>` first) whose inline style runs their
    /// `show-pointer-ani` animation, the red dot nodriver draws on each click,
    /// zendriver on its script click and on a mouse click whose element stays,
    /// and SeleniumBase's CDP mode on `click_with_offset`. Nothing else uses
    /// that name; false is no proof that none of them clicked.
    pub driver_marker: bool,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct WebRtc {
    /// `RTCPeerConnection` constructed without throwing.
    pub supported: bool,
    /// ICE gathering produced at least one candidate.
    pub gathered: bool,
    /// Host-candidate addresses (often mDNS `*.local` in modern browsers).
    pub host_candidates: Vec<String>,
    /// Server-reflexive (public) addresses — usually empty under a strict
    /// `connect-src 'self'` CSP that blocks STUN, but populated when the page
    /// is allowed STUN or the client used a relay.
    pub srflx_candidates: Vec<String>,
    /// All candidates resolved to plain (non-mDNS) private RFC1918, link-local,
    /// carrier-grade NAT (100.64.0.0/10) or 192.0.0.0/24 IPs.
    pub local_ips: Vec<String>,
    /// All candidates resolved to public IPs.
    pub public_ips: Vec<String>,
    /// Only obfuscated mDNS candidates were seen (privacy-preserving browser).
    pub mdns_only: bool,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct JsLeaks {
    /// The JavaScript probe ran. This distinguishes a genuinely empty browser
    /// surface from an omitted/malformed partial payload.
    pub reported: bool,
    pub webdriver: bool,
    /// Named headless/automation tells the probe found (e.g. `"no_plugins"`,
    /// `"cdc_props"`, `"headless_ua"`, `"missing_chrome"`).
    pub headless_hints: Vec<String>,
    pub languages: Vec<String>,
    pub language: Option<String>,
    pub plugins: u32,
    pub mime_types: u32,
    pub hardware_concurrency: i32,
    pub device_memory: f32,
    /// `navigator.platform`.
    pub platform: Option<String>,
    /// `navigator.userAgentData.platform` (UA-CH high-entropy), when granted.
    pub ua_data_platform: Option<String>,
    pub max_touch_points: i32,
    /// Automation driver property names found on `window`/`document`/`navigator`.
    pub automation_props: Vec<String>,
    /// A DevTools client is sent the page's console calls: a driver, or an
    /// open DevTools window. Chromium only.
    pub devtools_client: bool,
    /// `Notification.permission` vs `permissions.query` inconsistency, a classic
    /// headless tell.
    pub permission_anomaly: bool,
    pub pdf_viewer_enabled: Option<bool>,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Locale {
    /// IANA tz from `Intl.DateTimeFormat().resolvedOptions().timeZone`.
    pub timezone: Option<String>,
    /// `-new Date().getTimezoneOffset()` minutes east of UTC.
    pub tz_offset_min: i32,
    pub languages: Vec<String>,
    pub locale: Option<String>,
}

/// FROST = *Fingerprinting Remotely using OPFS-based SSD Timing* (Weissteiner
/// et al.). The covert channel is not run: only the storage-timing **feature
/// vector** and the capability flags are collected. Only the capability is
/// scored; [`score_storage`] says why the timings cannot be.
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Frost {
    /// Origin Private File System reachable (`navigator.storage.getDirectory`).
    pub opfs: bool,
    /// `createSyncAccessHandle` worked (sync low-overhead I/O path).
    pub sync_access: bool,
    /// `crossOriginIsolated` — gates high-resolution `performance.now()`.
    pub cross_origin_isolated: bool,
    /// Observed timer granularity in ms (e.g. 0.005, 0.1, 1.0).
    pub timer_resolution_ms: f64,
    pub samples: u32,
    pub read_median_ms: f64,
    pub read_p10_ms: f64,
    pub read_p90_ms: f64,
    pub read_stdev_ms: f64,
    pub read_min_ms: f64,
    pub write_ms: f64,
    /// `navigator.storage.estimate().quota` in MB.
    pub quota_mb: f64,
    /// Probe's own coarse class guess: `"ssd" | "slow" | "unknown"`. Shown,
    /// never scored.
    pub storage_class: Option<String>,
    /// Probe's device-class guess used to pick the storage-timing bands:
    /// `"mobile" | "desktop" | "unknown"`. Informational, never scored.
    pub device_class: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Screen {
    pub width: i32,
    pub height: i32,
    pub avail_width: i32,
    pub avail_height: i32,
    pub device_pixel_ratio: f32,
    pub color_depth: i32,
    pub inner_width: i32,
    pub inner_height: i32,
    /// Window size with its frame. Telemetry: headless reports outer == inner,
    /// but so do fullscreen windows and Firefox's resistFingerprinting.
    pub outer_width: i32,
    pub outer_height: i32,
}

// ===========================================================================
// Server-derived signals.
// ===========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ServerSignals {
    pub ip: String,
    /// Negotiated HTTP version of *this* request: `"h1" | "h2" | "h3"`.
    pub protocol: &'static str,
    pub user_agent: Option<String>,
    pub p0f_label: String,
    pub base_score: u32,
    pub base_reason: String,
    pub final_label: String,
    pub rtt_ms: Option<f64>,
    pub geo_cc: Option<String>,
    #[serde(skip)]
    pub geo_rtt_region: Option<String>,
    pub geo_delta: u32,
    pub geo_reason: String,
    /// Actively-measured application-layer (WebSocket) RTT in ms, if the browser
    /// completed the `/ws` timing handshake. Compared against `rtt_ms` (passive
    /// TCP) + the geo floor to unmask TCP-terminating proxies. Filled by the /me
    /// handler from the shared [`crate::ws_rtt::AppRttStore`]; `None` = not measured.
    pub ws_rtt_ms: Option<f64>,
    /// Completed challenge/response rounds behind `ws_rtt_ms`.
    pub ws_rtt_samples: u8,
    /// Independent TCP connections in the completed token-bound batch.
    pub ws_rtt_connections: u8,
    /// Enough rounds landed (and digests verified) for the measurement to score.
    pub ws_rtt_valid: bool,
    /// Median of three exact token-bound WebSocket TCP handshake RTTs.
    pub ws_tcp_rtt_ms: Option<f64>,
    /// The two exact handshake RTTs (low, high) when one of the three was not
    /// captured and `ws_tcp_rtt_ms` has no median (see `ws_tcp_agreed`).
    pub ws_tcp_pair_ms: Option<(f64, f64)>,
    /// Server-timed `/ws` connection-SETUP round-trip (upgrade → first client
    /// frame), ms. A second, independent app-layer sample that only dampens or
    /// corroborates `relay_leg`'s gap tiers ([`crate::geo_rtt::relay_leg`]) —
    /// never scored on its own. `None` = not measured (fail-open).
    pub ws_setup_ms: Option<f64>,
    /// Median over the three `/ws` connections of the fastest WebSocket pong
    /// (`ws_rtt::Pongs`): the round trip to the browser's network code, which
    /// answers pings without page script. `None` when a connection had no pings
    /// (other engines), fewer than five pongs within the 3 s round timeout, or
    /// server lag. Beside a geo-RTT finding `relay_leg` needs it, and pongs
    /// that do not trail the replies (`ws_ping` not `late`).
    pub ws_stack_rtt_ms: Option<f64>,
    /// The app RTT the rules compare (`relay_leg`'s gap tiers and the
    /// `network.app_rtt` app-geo tier): per connection `ws_rtt_ms` capped at
    /// its fastest pong + 10 ms (`ws_rtt::pong_cap`, also one read while the
    /// server lagged), median of three. Equal to `ws_rtt_ms` without pongs,
    /// never above it.
    pub ws_net_rtt_ms: Option<f64>,
    /// The smallest net app RTT − own handshake RTT over the `/ws`
    /// handshakes that agree (`ws_rtt::PairedRtt`); with three exact
    /// handshakes within the sniffer TTL only. Can only lower `relay_leg`'s
    /// gap tiers.
    pub ws_pair_gap_ms: Option<f64>,
    /// The smallest net app RTT / own handshake RTT over the same connections.
    pub ws_pair_ratio: Option<f64>,
    /// The smallest ping RTT − own handshake RTT over the three connections,
    /// when all three have a ping RTT and their handshakes agree. Logged as
    /// `ws_ping`'s class, never scored.
    pub ws_stack_excess_ms: Option<f64>,
    /// `ws_rtt::AppRttRecord::ping_class`: `-` (no pings), `nopong`, `lag`,
    /// `late`, `nobase`, `near`, `relay` or `relay_far`. Logged, 0 points;
    /// also sets `relay_leg.ping`.
    pub ws_ping: &'static str,
    /// The most late, non-lagged pongs on one `/ws` connection
    /// (`ws_rtt::AppRttRecord::late_pongs`); `None` without pings.
    pub ws_pong_late: Option<u8>,
    /// The fastest ICMP echo reply from the address of the page's `/ws`
    /// connections, ms, once its burst is done (`icmp_probe`, off unless
    /// `ICMP_PROBE=1`). Never scored, hashed or mirrored into v21.
    pub icmp_rtt_ms: Option<f64>,
    /// `icmp_probe::icmp_class` of that reply against the page load's trusted
    /// TCP handshake RTT: `-`, `pending`, `noreply`, `nobase`, `near`, `leg`
    /// or `leg_far`. Logged as `icmp=`, 0 points.
    pub icmp: &'static str,
    /// The class of the network leg hidden behind the TCP handshake and
    /// whether the pings show it (`geo_rtt::relay_leg`); set by `merge`.
    pub relay_leg: Option<crate::geo_rtt::RelayLeg>,
    /// The server itself lagged while it timed the batch
    /// (`ws_rtt::AppRttRecord::lag_us`): `ws_net_rtt_ms` and `ws_setup_ms`
    /// may hold its lag, up to `ws_rtt_lag_ms` and `ws_setup_lag_ms`. The
    /// server lag of `ws_ping` `lag`, not its `late`.
    pub ws_rtt_lagged: bool,
    /// How much of the server's own lag `ws_net_rtt_ms` may hold, ms (0
    /// unless `ws_rtt_lagged`): every rule that reads it as too high reads
    /// it less this (`geo_rtt::WsPairs::lag_ms`); below the floor reads it
    /// as measured. Scored, never shown.
    #[serde(skip)]
    pub ws_rtt_lag_ms: f64,
    /// Likewise for `ws_setup_ms` (`ws_rtt::AppRttRecord::setup_lag_us`,
    /// `geo_rtt::WsPairs::setup_lag_ms`). Scored, never shown.
    #[serde(skip)]
    pub ws_setup_lag_ms: f64,
    /// HTTP/3 only: this QUIC connection's own `(min, smoothed)` RTT in ms
    /// (`h3_server::QuicRtt`). Judged only in place of the page's /ws
    /// handshakes (`quic_rtt_judged`) and only ever adds a finding: a client
    /// can shorten its QUIC samples (an early ACK) or stretch them (a late
    /// one), not a TCP handshake.
    pub quic_rtt_ms: Option<(f64, f64)>,
    /// This TCP connection's TLS reply timing (`p0f_fp::RelayTiming`), ms: the
    /// ClientHello's wait after the handshake ACK (G) and the TLS reply's lag
    /// behind the endpoint's ACK of the server's flight (H), bounded by the
    /// client's TCP timestamps unless the class is `nots_*`. Only with a hello
    /// the listener read on this connection (`ja4_exact`); never over HTTP/3.
    pub hello_gap_ms: Option<f64>,
    pub tls_hidden_rtt_ms: Option<f64>,
    /// The same over the page's three `/ws` connections: each view's
    /// minimum (`ws_rtt::page_relay`).
    pub ws_hello_gap_ms: Option<f64>,
    pub ws_tls_hidden_rtt_ms: Option<f64>,
    /// `geo_rtt::relay_class` of each: shown and logged (`tls_relay=`), never
    /// scored. Carrier, satellite and in-flight PEPs terminate TCP in front of
    /// real people too.
    pub tls_relay_own: &'static str,
    pub tls_relay_page: &'static str,
    /// The page's `/ws` batch is young enough that a handshake RTT missing
    /// from it was never captured rather than aged out
    /// (`ws_rtt::AppRttRecord::tcp_window`). `quic_rtt_judged` needs it.
    #[serde(skip)]
    pub ws_tcp_window: bool,
    pub mss: Option<u16>,
    pub mtu: Option<u16>,
    pub mtu_reduced: bool,
    /// Normalised passive TCP/IP stack signature (p0f) — server-observed network
    /// fingerprint, e.g. `64:65535:7:MNWNNTS:1`. Network-path independent.
    pub tcp_sig: Option<String>,
    /// DF, IP-ID-is-zero and ECN of this connection's own fresh exact SYN or,
    /// without one (always over h3), of the page load's three `/ws` SYNs when
    /// all three carry the same bits within the sniffer TTL; never the per-IP
    /// fallback. Shown, never scored (see `p0f_fp::IpLayer`).
    pub syn_ip: Option<crate::p0f_fp::IpLayer>,
    /// IPv6 extension headers or IPv4 options the kernel accepted, on this
    /// connection's own exact SYN or on all three `/ws` SYNs of the page load
    /// (`p0f_fp::ip_layer_anomaly`). Scored as a transport finding.
    #[serde(skip)]
    pub syn_ip_anomaly: Option<&'static str>,
    /// The same SYN, or all three `/ws` SYNs, arrived in IP fragments
    /// (`p0f_fp::FRAGMENTED_SYN`).
    #[serde(skip)]
    pub syn_fragmented: bool,
    /// Hash of stable HTTP request headers (accept-language/encoding, sec-ch-ua*,
    /// UA) — a server-observed browser fingerprint that JS spoofing can't change.
    pub http_fp: String,
    /// Passive TLS ClientHello fingerprint (JA4): over TCP the hello the
    /// listener read ([`crate::hello_tap`]), over HTTP/3 the connection's own
    /// QUIC hello ([`crate::quic_hello`], set by `apply_quic_hello`), the
    /// captured Initials' only when that tap read none. `None` when there is
    /// none (expired, a hello the parser refused) — fail-open, never scored by
    /// its absence. A network-path- and JS-independent TLS-stack id.
    pub ja4: Option<String>,
    /// The captured TLS ClientHello carried GREASE values. `Some(false)` for a
    /// browser-claiming UA is a strong "not a real browser TLS stack" tell;
    /// `None` means no ClientHello was captured (no signal).
    pub tls_grease: Option<bool>,
    pub tls_alpn: Vec<String>,
    pub tls_semantic_issues: u8,
    pub tls_client_hello_bytes: Option<u16>,
    pub quic_version: Option<u32>,
    pub quic_initial_valid: Option<bool>,
    /// HTTP/3 only: this connection's first Initial was numbered 0, as the
    /// sniffer read it, from this connection's own record (never the per-IP
    /// fallback) and only when it holds the hello quinn read
    /// (`web_service::apply_quic_hello`); `None` otherwise. Chromium numbers
    /// its first packet 1 (`stack_fp::quic_pn_mismatch`, through `quic_stack`).
    pub quic_pn_zero: Option<bool>,
    /// `tls_fp::MARK_*` bits of this connection's own ClientHello: `None`
    /// unless it was captured exactly (never the per-IP fallback), `Some(0)`
    /// captured without any. Scored under a Firefox UA over TCP
    /// (`stack_fp::ja4_mismatch`), and over HTTP/3 its ALPS bits under a
    /// Chromium UA (`stack_fp::quic_alps_mismatch`, through `quic_stack`).
    pub tls_marks: Option<u8>,
    /// `tls_fp::LEGACY_*` classes (RC4, NULL, export, anonymous, single DES)
    /// offered by this connection's own TCP ClientHello; 0 without one (a
    /// per-IP fallback, a missed hello, HTTP/3). `stack_fp::legacy_suites`.
    pub tls_legacy_suites: u8,
    /// The same hello offers a cipher suite outside Chromium's set
    /// (`stack_fp::non_chromium_suites`); false without one. Judged under a
    /// Chromium UA (`stack_fp::ja4_mismatch`).
    #[serde(skip)]
    pub tls_non_chromium_suites: bool,
    /// HTTP/3 only: the TCP ClientHello of the page load's three token-bound
    /// `/ws` connections, when all three were read and agree, within the
    /// sniffer TTL, under an `expected_h3` or judged Safari UA
    /// (`apply_sibling_hello`). The TCP stack rules judge it in place of a
    /// hello this request does not have ([`tcp_hello`]).
    pub sibling_hello: Option<SiblingHello>,
    /// This QUIC connection's transport parameters, as presence bits: `g1v1r1`
    /// = a GREASE parameter, a version list, a reserved version in it; `-` when
    /// the hello had no readable ones (absent, over 4 KiB, malformed). Over
    /// HTTP/3 only (see `web_service::apply_quic_hello`).
    pub quic_tp: Option<String>,
    /// [points, reason] when this connection's QUIC ClientHello is a sorted
    /// template (45, `stack_fp::quic_hello_mismatch`), its transport
    /// parameters are not quiche's (30, `stack_fp::quic_mismatch`), it
    /// offers h3 without ALPS (30, `stack_fp::quic_alps_mismatch`) or its
    /// first Initial was numbered 0 (30, `stack_fp::quic_pn_mismatch`), under
    /// a judged Chromium UA, or it carries no GREASE under an iOS Safari 18+ UA
    /// (30, `stack_fp::webkit_quic_mismatch`). The parts join into one
    /// finding at the highest weight.
    pub quic_stack: Option<(u32, String)>,
    /// HTTP/3 only: `QuicHello::extensions_ascending` of this connection's own
    /// hello, under any UA, for the `me_verdict` audit token; `None`
    /// otherwise. Not in the `/me` JSON.
    #[serde(skip)]
    pub quic_ext_sorted: Option<bool>,
    /// Autonomous System Number of the client IP (GeoLite2-ASN), if resolved.
    pub asn: Option<u32>,
    /// ASN organization string (e.g. "Hetzner Online GmbH"), if resolved.
    pub asn_org: Option<String>,
    /// The client IP belongs to a cloud/hosting/datacenter network.
    pub datacenter: bool,
    /// `datacenter` came from the org name alone (see `AsnInfo::by_name_only`).
    pub datacenter_by_name_only: bool,
    /// The loaded ASN database has no record of this public address
    /// (`AsnDb::unlisted`): weak tunnel evidence, scored only beside a
    /// clamped MSS ([`NO_ASN_REASON`]).
    #[serde(skip)]
    pub asn_unlisted: bool,
    /// Reverse DNS of the address, when a lookup already answered (see
    /// [`crate::rdns`]; off unless `RDNS_LOOKUPS=1` and `RDNS_RESOLVER` names a
    /// loopback resolver).
    pub rdns: Option<crate::rdns::Ptr>,
    /// Prefix length of the client IP's ASN allocation block (see `AsnInfo`).
    pub asn_prefix_len: Option<u8>,
    /// Network hop count derived from the SYN TTL (`ttl_c - raw_ttl`), if captured.
    /// A near-zero distance from a *public* IP means the peer is co-located with
    /// the server — i.e. a proxy/VPN exit in the same datacenter.
    pub hops: Option<u8>,
    /// The TCP/IP fingerprint came from a fresh **exact** `(ip,port)` match (not
    /// the per-IP fallback). High-weight network rules only fire when true, so a
    /// neighbour's fingerprint behind the same NAT IP can't trigger a block.
    pub fp_exact: bool,
    /// The `rtt_ms` is this connection's own measured handshake RTT (exact record,
    /// non-zero), not a per-IP fallback (a NAT neighbour's). Rules that trust the
    /// RTT *value* — the geo-floor penalty and the app-RTT gap — require this, not
    /// just `fp_exact` (which is true even when the RTT lookup fell back).
    pub rtt_exact: bool,
    /// The TLS JA4 came from a fresh exact `(ip,port)` match.
    pub ja4_exact: bool,
    /// The client's DNS resolver geo-country differs from the connection IP's
    /// country — a classic VPN/proxy DNS leak. Only set when the (opt-in) DNS
    /// probe captured the resolver for this page load.
    pub dns_leak: bool,
    /// Geo-country of the DNS resolver that looked up the probe hostname (if any).
    pub dns_resolver_cc: Option<String>,
    /// The DNS resolver is in a hosting/VPN ASN and is NOT a known public resolver
    /// — a same-country VPN/tunnel DNS tell the country-mismatch check misses.
    pub dns_resolver_hosting: bool,
    /// Behavioral request-timing summary for this IP (rate + cadence). Filled by
    /// the /me handler from the live request tracker; all-zero ⇒ no history.
    pub req_count_10s: u32,
    pub req_count_60s: u32,
    pub cadence_cv: Option<f64>,
    /// Robust cadence dispersion (MAD÷median) and peak autocorrelation — harden the
    /// robotic-cadence rule against jitter/outlier injection and periodic patterns.
    pub cadence_mad_ratio: Option<f64>,
    pub cadence_autocorr: Option<f64>,
    pub mean_gap_ms: f64,
    pub behavior_span_secs: f64,
    pub behavior_samples: u32,
    /// UA claims a browser family (Chrome/Firefox/Chromium/Edge) that supports
    /// HTTP/3 and is therefore expected to use it.
    pub expected_h3: bool,
    /// Whether the H3 rule is currently active (mirrors [`h3_enabled`]).
    pub h3_enforced: bool,
    /// This client (IP) has completed a real QUIC/HTTP-3 handshake recently —
    /// i.e. it produced an HTTP/3 fingerprint.
    pub h3_seen: bool,
    /// How many of the `honeypot_total` tracked images the client actually
    /// fetched (server-verified, not client-reported).
    pub honeypot_loaded: u8,
    pub honeypot_total: u8,
    /// The page's never-visible lazy decoy was requested.
    pub honeypot_trap: bool,
    /// Every lazy-in-view decoy was requested, which takes resolving the
    /// decoys' CSS cascade (see [`crate::honeypot`]); the page hidden or not.
    pub honeypot_in_view: bool,
    /// Two mutually exclusive CSS `pointer` beacons were both requested.
    pub honeypot_css_conflict: bool,
    /// ...each by a request without `Sec-Fetch-Dest`
    /// ([`crate::honeypot::HpSummary::css_conflict_unlabelled`]).
    #[serde(skip)]
    pub honeypot_css_conflict_unlabelled: bool,
    /// Primary pointer the CSS engine reported through the decoy beacons:
    /// `"coarse" | "fine" | "none"`. Server-verified.
    pub css_pointer: Option<String>,
    /// The phone-sized `device-width` beacon fired; `None` until a pointer
    /// beacon proves the CSS engine evaluated the page.
    pub css_small_screen: Option<bool>,
    /// Decoy request order, `<role>@<ms>` (see [`crate::honeypot::HpSummary`]).
    /// Telemetry for calibration; not scored.
    pub honeypot_order: String,
    /// `/me` verdicts admitted for this page token, this one included; 0
    /// without a valid token. Decision log only (`me_verdict seq=`).
    #[serde(skip)]
    pub honeypot_verdicts: u8,
    /// This connection's HTTP/2 preface (see [`crate::stack_fp`]); `None` on
    /// HTTP/1.1 and HTTP/3.
    pub h2: Option<crate::stack_fp::H2Print>,
    /// This connection's HTTP/3 request preface (see [`crate::h3_tap`]); set
    /// only on an HTTP/3 `POST /me`, as `h2` only on a TCP one.
    pub h3: Option<crate::h3_tap::H3Print>,
    /// Address the page's WebRTC traffic left from, seen by the TURN endpoint.
    pub udp_egress: Option<String>,
    /// That address is in the connection's own network (same ASN, or the same
    /// /24 or /48): one carrier's NAT pool may give TCP and UDP different IPs.
    pub udp_egress_same_network: bool,
    /// Country of the UDP egress address.
    pub udp_egress_cc: Option<String>,
    /// On an IPv4 connection, the address the page's WebRTC traffic left from
    /// over IPv6 (the endpoint answers at its IPv6 address too), with that
    /// address's country, ASN, organisation and hosting class.
    pub udp_egress_v6: Option<String>,
    pub udp_egress_v6_cc: Option<String>,
    pub udp_egress_v6_asn: Option<u32>,
    pub udp_egress_v6_org: Option<String>,
    pub udp_egress_v6_hosting: bool,
    /// The hosting class rests on the org name alone (see `AsnInfo::by_name_only`).
    pub udp_egress_v6_by_name_only: bool,
    /// HTTP forwarding/proxy header names present on this request (`Via`,
    /// `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, …). At a directly-exposed
    /// origin (no trusted front proxy) these indicate a client-side proxy/CDN
    /// between the user and the server. Filled by the /me handlers via
    /// `apply_proxy_headers`.
    pub proxy_headers: Vec<String>,
    /// A client IP carried in a forwarding header parsed to a private/CGNAT address
    /// — a proxy leaking the user's internal address (the classic passive tell).
    pub proxy_private_client: bool,
    /// Within-connection TCP timestamp clock frequency (Hz), if measured from this
    /// connection's own handshake (exact + non-zero). Real stacks cluster at
    /// 100/250/300/1000 Hz; a wildly implausible value is a crafted/emulated stack.
    /// Without an exact SYN of its own (always over h3), the first `/ws` SYN's
    /// (`apply_sibling_syn`).
    pub tcp_clock_hz: Option<u16>,
    /// The clock rate the page load's three `/ws` SYNs agreed on, each over a
    /// handshake of 50 ms or more, within the sniffer TTL
    /// (`ws_rtt::WsClock::Agreed`).
    pub ws_tcp_clock_hz: Option<u16>,
    /// Those SYNs' clocks, or their stacks, disagreed (`ws_rtt::WsClock::Mixed`).
    #[serde(skip)]
    pub ws_tcp_clock_mixed: bool,
    /// [`load_clock_class`], for every verdict: `-`, `ms`, `jiffies`, `other`
    /// or `mixed`. Logged as `clock=`; `clock_relay` reads it. Set by `merge`.
    pub tcp_clock_class: &'static str,
    /// [`rtt_budget`], for a verdict with a valid /ws batch: the round trip
    /// left past the GeoIP country's floor and the countries no leg within it
    /// reaches. Shown, never scored, logged or hashed. Set by `merge`.
    pub rtt_budget: Option<crate::rtt_budget::RttBudget>,
    /// The request did not carry the page's same-origin `fetch()` tuple
    /// (`Sec-Fetch-Site/Mode/Dest`): none at all, a navigation's, or another;
    /// `fetch_metadata_conflict` names which unless none was sent. Filled by
    /// the /me handlers, and on the page request by the page handlers, where
    /// it means none or part of the tuple
    /// (`web_service::page_fetch_metadata_flags`).
    pub fetch_metadata_missing: bool,
    /// The finding's reason other than a request with no `Sec-Fetch-*` at all
    /// (`web_service::fetch_metadata_flags`): the shape sent instead of the
    /// tuple, or a header contradicting it.
    pub fetch_metadata_conflict: Option<&'static str>,
    /// In shadow: on a navigation to `/me` over HTTP/2 or HTTP/3 whose
    /// connection was served the scanner page, whether the connection asked for
    /// nothing else and nothing of that page was asked for anywhere
    /// (`web_service::apply_page_then_me`); `None` where not judged. Decision
    /// log only (`me_verdict shadow=`).
    #[serde(skip)]
    pub page_then_me: Option<bool>,
    /// Browser-controlled UA Client Hint platform contradicts the HTTP UA OS.
    pub ua_ch_platform_mismatch: bool,
    /// Client hints (`sec-ch-ua`) contradict the User-Agent: weight and reason
    /// from `web_service::client_hints_issue`.
    pub client_hints: Option<(u32, String)>,
    /// The Chromium major `sec-ch-ua` names.
    pub ch_chromium_major: Option<u32>,
    /// Primary subtag of the first `Accept-Language` entry.
    pub accept_language: Option<String>,
    /// The request had no `Accept-Language` to compare: missing, empty or `*`.
    pub accept_language_absent: bool,
    /// `sec-ch-ua` names the brand "Google Chrome" (see
    /// `web_service::names_google_chrome`).
    pub chrome_brand: bool,
    /// The connection's TLS server name against this request's Host, from
    /// `web_service::sni_host_issue`: weight and reason.
    pub sni_host: Option<(u32, String)>,
    /// A JSON observation endpoint was called without an application/json media
    /// type. This is a request-contract mismatch, not a generic header quirk.
    pub json_content_type_invalid: bool,
    /// The packet capture lost packets in the last minute, or was not running
    /// in the last 90 s (see `P0fFp::capture_degraded`): a missing fingerprint
    /// may be a dropped packet, so a clean verdict is at most low-confidence.
    /// Never adds a finding.
    pub capture_degraded: bool,
}

/// What the TCP stack rules read of a page load's `/ws` ClientHello. Chromium
/// and Safari open each WebSocket on a connection of its own that offers only
/// `http/1.1` and no ALPS (Chrome 155 full and headless shell, Edge, Brave;
/// iOS Safari 27.0 and iOS 18 WebKit), so no rule judges its ALPN or ALPS
/// (`stack_fp::ja4_mismatch`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SiblingHello {
    pub ja4: String,
    pub grease: bool,
    /// `tls_fp::MARK_*` bits.
    pub marks: Option<u8>,
    /// `tls_fp::LEGACY_*` classes offered.
    pub legacy: u8,
    /// A cipher suite outside Chromium's set (`stack_fp::non_chromium_suites`).
    #[serde(skip)]
    pub non_chromium_suites: bool,
    /// When the hello was recorded (`Ja4Rec::ts`, epoch seconds); in a page
    /// load's aggregate, the oldest of the three. Used only within the
    /// sniffer TTL, like any JA4.
    #[serde(skip)]
    pub captured_at: u64,
}

impl SiblingHello {
    pub(crate) fn from_rec(r: &crate::p0f_fp::Ja4Rec) -> Self {
        SiblingHello {
            ja4: r.ja4.clone(),
            grease: r.has_grease,
            marks: Some(r.marks),
            legacy: r.legacy,
            non_chromium_suites: r.non_chromium_suites,
            captured_at: r.ts,
        }
    }

    /// The same TLS stack: version, SNI, cipher count, ALPN, cipher set,
    /// GREASE, marks and legacy suites. The extension count and hash differ
    /// between a fresh hello and a resumed one (PSK), so they are not
    /// compared, and no PSK identity is kept.
    pub(crate) fn same_stack(&self, other: &SiblingHello) -> bool {
        self.stack_parts() == other.stack_parts()
            && self.grease == other.grease
            && self.marks == other.marks
            && self.legacy == other.legacy
    }

    /// JA4 `t13d15`, the ALPN pair and the cipher hash.
    fn stack_parts(&self) -> (Option<&str>, Option<&str>, Option<&str>) {
        let ja4 = self.ja4.as_str();
        (ja4.get(..6), ja4.get(8..10), ja4.split('_').nth(1))
    }
}

/// Final fused verdict returned by `/me`.
#[derive(Debug, Clone, Serialize)]
pub struct MeVerdict {
    /// Stable scoring-policy identifier for client rollouts and audit trails.
    pub policy_version: &'static str,
    /// Automation axis (bot, headless, spoofed browser): the verdict score.
    pub score: u32,
    /// Anonymity axis (VPN, proxy, relay, datacenter, DNS leak, detour latency),
    /// 0..=100. Reported beside the verdict; it never decides the usual-site
    /// action and only raises the sensitive contexts in `site_risk`.
    pub anonymity: u32,
    /// Short labels of what the anonymity score saw ("VPN", "datacenter", …).
    pub anonymity_flags: Vec<&'static str>,
    /// The country a home-routed phone is probably roaming in ([`roaming_in`]).
    /// It explains the anonymity score and never lowers it: the clock is the
    /// client's word, and a VPN over a carrier's address looks the same.
    pub roaming: Option<&'static str>,
    /// Impact-adjusted presentation of the same detection evidence for three
    /// relying-party sensitivities. `score` remains the canonical likelihood;
    /// these values account for the larger consequence of a false accept on a
    /// government or financial service.
    pub site_risk: SiteRisk,
    pub action: &'static str,
    pub reasons: Vec<String>,
    /// Structured, stable counterparts to `reasons`; clients should branch on
    /// `code`/`category`, never English wording.
    pub signals: Vec<DetectionSignal>,
    pub server: ServerSignals,
    /// Echo so the JS knows over which protocol the XHR actually arrived.
    pub protocol: &'static str,
    pub expected_h3: bool,
    pub h3_active: bool,
    /// True once client signals have been merged in (POST vs. the initial GET).
    pub client_seen: bool,
    /// Coverage of independent connection-observation families. This is separate
    /// from risk: a low score with sparse capture is not presented as strong
    /// evidence that the client is clean.
    pub evidence_confidence: &'static str,
    pub evidence_families: Vec<&'static str>,
    pub insufficient_evidence: bool,
    /// Automation points per modality as the block gate counted them, client
    /// capped at 70 as in the score. Decision log only.
    #[serde(skip)]
    pub modalities: Vec<(&'static str, u32)>,
    /// The gate turned the score's block into a challenge. Decision log only.
    #[serde(skip)]
    pub gated: bool,
    /// Rules on trial (in shadow): each judged one by name and whether it
    /// fired. Never in the score, `reasons` or `signals`; decision log only
    /// (`me_verdict shadow=`).
    #[serde(skip)]
    pub shadow: Vec<(&'static str, bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SiteRisk {
    pub usual: u32,
    pub government: u32,
    pub financial: u32,
}

/// Convert the automation score into relying-party context risk, with the
/// anonymity score as a floor where a hidden origin matters.
///
/// The quadratic uplift is zero at the endpoints, largest in the uncertain
/// middle, monotonic, and never changes the underlying detector score. The
/// coefficients are policy impact weights, not additional detection evidence.
/// Anonymity never moves a usual site; a government or financial service asks
/// for a challenge from 45 and for strong authentication (the block band)
/// from 70.
pub fn contextual_site_risk(score: u32, anonymity: u32) -> SiteRisk {
    fn adjusted(score: u32, impact_weight: u64) -> u32 {
        let score = score.min(100) as u64;
        let uplift = (score * (100 - score) * impact_weight + 5_000) / 10_000;
        (score + uplift).min(100) as u32
    }

    let usual = score.min(100);
    let sensitive_floor = match anonymity {
        70.. => 76,
        45..=69 => 51,
        _ => 0,
    };
    SiteRisk {
        usual,
        government: adjusted(usual, 35).max(sensitive_floor),
        financial: adjusted(usual, 60).max(sensitive_floor),
    }
}

pub const POLICY_VERSION: &str = "2026-08-31.2";

#[derive(Debug, Clone, Serialize)]
pub struct DetectionSignal {
    pub code: &'static str,
    pub category: &'static str,
    /// `automation`, `anonymity`, or `none` (coverage notes); see [`Axis`].
    pub axis: Axis,
    pub message: String,
}

/// Stable metadata for existing human-readable findings. This central mapping
/// keeps the backward-compatible `reasons` array while giving integrations a
/// non-text contract and the UI a reliable category.
pub(crate) fn detection_signal(message: &str) -> DetectionSignal {
    let lower = message.to_ascii_lowercase();
    let (code, category) = if lower.starts_with("function.prototype.tostring is wrapped") {
        // First, and anchored: the reason quotes client-reported error
        // messages, which may contain any branch's keyword.
        ("automation.native_patch", "automation")
    } else if lower.starts_with("automation driver properties present") {
        // Anchored: /me quotes the client-sent property names.
        ("automation.driver_property", "automation")
    } else if lower.starts_with("platform spoof:") {
        // Anchored: the reason quotes the page's navigator.platform and UA-CH
        // platform ("udp egress", "no risk signals"…).
        ("consistency.platform", "browser")
    } else if lower.starts_with("accept-language header missing") {
        // Anchored, as is the next one: both quote the page's first language.
        ("consistency.accept_language_missing", "browser")
    } else if lower.starts_with("accept-language header") {
        ("consistency.accept_language", "browser")
    } else if lower.starts_with("devtools client attached") {
        ("automation.devtools_client", "automation")
    } else if lower.starts_with("clicks sent through the devtools protocol") {
        ("automation.devtools_input", "automation")
    } else if lower.starts_with("script-dispatched input events") {
        // Anchored: the reason quotes client-sent event types.
        ("automation.synthetic_input", "automation")
    } else if lower.starts_with("dismissed the privacy notice") {
        ("automation.instant_click", "automation")
    } else if lower.starts_with("native getters replaced")
        || lower.starts_with("page navigator differs from a worker's")
    {
        // Anchored: both quote client-sent getter names or navigator values.
        ("consistency.navigator_override", "browser")
    } else if lower.starts_with("client hints (javascript)") {
        // Anchored and early: the reason quotes client-chosen brand names
        // and platformVersion ("decoy", "istrusted"…).
        ("consistency.client_hints_js", "browser")
    } else if lower.starts_with("ipv6 traffic leaves from") {
        // Anchored and early too: the reason quotes two AS organisations,
        // whose names their operators choose.
        ("network.ipv6_leak", "network")
    } else if lower.starts_with("address with no record in the asn database") {
        // Anchored, ahead of "vpn" (network.vpn_proxy), which it names.
        ("network.no_asn", "network")
    } else if lower.starts_with("browser ua on a datacenter/hosting ip")
        || lower.starts_with("connection from datacenter/hosting network")
    {
        // Anchored for the same reason: both quote the AS organisation, whose
        // name may contain "storage" (`browser.storage`).
        ("network.datacenter", "network")
    } else if lower.starts_with("user activation without input") {
        ("automation.activation_no_input", "automation")
    } else if lower.starts_with("click marker of a browser-automation driver") {
        ("automation.driver_marker", "automation")
    } else if lower.starts_with("page loaded but its probe never reported") {
        ("behavior.page_without_probe", "behavior")
    } else if lower.starts_with("engine or hardware is not") {
        ("consistency.device_reference", "browser")
    } else if lower.starts_with("webgpu and webgl name") {
        ("consistency.gpu_api", "browser")
    } else if lower.starts_with("windows software webgl") {
        // Anchored: it quotes the client's renderer string. A GPU-less
        // Windows, not a headless tell; a code of its own, as WARP backs
        // the Windows claim that `browser.gpu` findings cast doubt on.
        ("browser.software_gpu", "browser")
    } else if lower.starts_with("software webgl renderer") {
        // Anchored, as is the next one: both quote the client's renderer
        // string (and platform), which could carry any branch's keyword and
        // move the finding to the anonymity axis.
        ("automation.headless_hint", "automation")
    } else if lower.starts_with("webgl gpu '") {
        ("consistency.platform", "browser")
    } else if lower.starts_with("relay between the browser") {
        // Anchored too: the reason names the stacks it compared and can say
        // "scanner-shaped", which has a code of its own further down.
        ("network.tcp_relay", "network")
    } else if lower.starts_with("hidden network leg") {
        // Anchored, ahead of every contains-branch: its tier's kind says
        // "proxy", "tunnel" or "setup RTT", which route elsewhere below.
        ("network.relay_leg", "network")
    } else if lower.contains("no risk signals") {
        ("none", "none")
    } else if lower.contains("fingerprint not captured") {
        // Capture coverage, not evidence: a QUIC visit has no SYN to fingerprint.
        // Scored 0 and kept for audit; UIs must not present it as a finding.
        ("coverage.os_fingerprint_missing", "coverage")
    } else if lower.contains("os family uncertain") {
        // A valid SYN whose option layout names no single OS family (M,N,W,S,T
        // is FreeBSD or Windows with timestamps, no window scaling, a mangled
        // layout). Also scored 0: missing evidence.
        ("coverage.os_family_uncertain", "coverage")
    } else if lower.contains("intercepting proxy") {
        // Collapsed transport-stack mismatches; ahead of "tls"/"spoofed ua".
        ("network.interception", "network")
    } else if lower.contains("server name (sni)") {
        // Ahead of every one-word branch: the reason quotes client-chosen
        // names, which could contain "rtt", "vpn" or "tls".
        ("protocol.sni_host", "protocol")
    } else if lower.starts_with("reverse dns names") {
        // Early for the same reason: the reverse name is chosen by whoever
        // runs the address block.
        ("network.rdns", "network")
    } else if lower.contains("http/2 connection preface") {
        ("protocol.h2_fingerprint", "protocol")
    } else if lower.contains("http/3 request preface") {
        // Like the HTTP/2 preface, it names a joined stack finding, also
        // behind stronger TLS or QUIC transport-parameter parts.
        ("protocol.h3_fingerprint", "protocol")
    } else if lower.starts_with("tls key share")
        || lower.starts_with("tls clienthello")
        || lower.starts_with("browser ua but tls clienthello")
    {
        // Anchored, ahead of the "quic" branch (protocol.http3, anonymity): a
        // stack finding they lead may name QUIC transport parameters further
        // on (over HTTP/3, beside the page's `/ws` hello).
        ("protocol.tls_fingerprint", "protocol")
    } else if lower.starts_with("quic transport parameters")
        || lower.starts_with("quic clienthello")
        || lower.starts_with("quic first initial")
    {
        // Anchored, ahead of the "quic" branch (protocol.http3, anonymity);
        // none of these reasons quotes anything from the client.
        ("protocol.quic_fingerprint", "protocol")
    } else if lower.starts_with("quic initial violated") {
        // Anchored, ahead of the "quic" branch (protocol.http3, anonymity):
        // a malformed Initial is a fact about the client's stack.
        ("protocol.quic_initial", "protocol")
    } else if lower.contains("udp egress") {
        ("network.udp_egress", "network")
    } else if lower.contains("decoy") {
        // Ahead of "server-verified" (asset_honeypot) and "headless".
        ("behavior.decoy_trap", "behavior")
    } else if lower.contains("without touching") {
        // Ahead of the "screen" geometry branch.
        ("behavior.touchless_scroll", "behavior")
    } else if lower.contains("client hints") {
        ("consistency.client_hints", "browser")
    } else if lower.contains("accept-language") {
        // Ahead of "navigator.languages" (browser.languages_empty).
        ("consistency.accept_language", "browser")
    } else if lower.starts_with("none of the fonts every") {
        ("consistency.os_fonts", "browser")
    } else if lower.contains("h.264/aac") {
        ("consistency.media_codecs", "browser")
    } else if lower.contains("input device") {
        ("consistency.input_device", "browser")
    } else if lower.contains("overridden in js") {
        // Ahead of the "screen"/"devicepixelratio" geometry branch.
        ("consistency.css_media", "browser")
    } else if lower.contains("navigator.webdriver") {
        ("automation.webdriver", "automation")
    } else if lower.contains("automation driver") {
        ("automation.driver_property", "automation")
    } else if lower.contains("permission state") || lower.contains("notification/permission") {
        // Checked BEFORE the headless branch: the /me phrasing carries a
        // "(headless)" suffix, so ordering it after `headless` would give the same
        // finding two different codes across /me and v21 and double-render it.
        ("automation.permission_inconsistency", "automation")
    } else if lower.contains("headless") {
        ("automation.headless_hint", "automation")
    } else if lower.contains("useragent conflicts") || lower.contains("user-agent conflicts") {
        ("consistency.user_agent", "browser")
    } else if lower.contains("platform")
        && (lower.contains("conflict") || lower.contains("contradict") || lower.contains("spoof"))
    {
        ("consistency.platform", "browser")
    } else if lower.contains("plugin") || lower.contains("pdf viewer") {
        ("browser.plugin_surface", "browser")
    } else if lower.contains("hardwareconcurrency") {
        ("browser.hardware_concurrency", "browser")
    } else if lower.contains("navigator.languages") {
        ("browser.languages_empty", "browser")
    } else if lower.contains("screen") || lower.contains("devicepixelratio") {
        ("browser.screen_geometry", "browser")
    } else if lower.contains("webgl") || lower.contains("gpu") {
        ("browser.gpu", "browser")
    } else if lower.contains("opfs") || lower.contains("storage") {
        ("browser.storage", "browser")
    } else if lower.contains("webrtc") {
        ("network.webrtc_split", "network")
    } else if lower.contains("extreme geo-rtt") && lower.contains("timezone") {
        ("network.geo_rtt_timezone", "network")
    } else if lower.contains("locale") || lower.contains("timezone") {
        ("consistency.locale", "browser")
    } else if lower.contains("tracked page images") || lower.contains("server-verified") {
        ("behavior.asset_honeypot", "behavior")
    } else if lower.contains("app-rtt") {
        // Active WebSocket app-vs-TCP triangulation (all three tiers). A dedicated
        // code so the client can dedup/route it without leaning on the shared
        // "rtt" stem it would otherwise collapse into `network.geo_rtt`.
        ("network.app_rtt", "network")
    } else if lower.contains("rtt") || lower.contains("geo") {
        ("network.geo_rtt", "network")
    } else if lower.contains("dns resolver") {
        // Ahead of "tunnel": the hosting-resolver reason says "tunnel DNS".
        ("network.dns", "network")
    } else if lower.contains("mtu") || lower.contains("tunnel") {
        ("network.mtu", "network")
    } else if lower.contains("http/3") || lower.contains("quic") {
        ("protocol.http3", "protocol")
    } else if lower.contains("ja4") || lower.contains("grease") || lower.contains("tls") {
        ("protocol.tls_fingerprint", "protocol")
    } else if lower.contains("network hops") {
        ("network.hop_count", "network")
    } else if lower.contains("tcp timestamp") {
        ("network.tcp_clock", "network")
    } else if lower.contains("fetch-metadata") {
        ("protocol.fetch_metadata", "protocol")
    } else if lower.contains("json content-type") {
        ("protocol.content_type", "protocol")
    } else if lower.contains("forwarding header") || lower.contains("forwarded client") {
        ("network.proxy_header", "network")
    } else if lower.contains("cadence") || lower.contains("request rate") || lower.contains("burst")
    {
        ("behavior.request_timing", "behavior")
    } else if lower.contains("crafted syn") || lower.contains("scanner") {
        ("network.scanner", "network")
    } else if lower.contains("non-browser") || lower.contains("unrecognised user-agent") {
        ("browser.non_browser_ua", "browser")
    } else if lower.contains("spoofed ua") || lower.contains("stack differs") {
        ("consistency.os_user_agent", "network")
    } else if lower.contains("vpn") || lower.contains("proxy") {
        ("network.vpn_proxy", "network")
    } else if lower.contains("anomalous tcp") {
        ("network.stack_anomaly", "network")
    } else {
        ("unclassified", "other")
    };
    DetectionSignal {
        code,
        category,
        axis: axis_of(code),
        message: message.to_owned(),
    }
}

// ===========================================================================
// Server-signal collection.
// ===========================================================================

/// Map an `http::Version` to the short protocol tag.
pub fn protocol_tag(v: Version) -> &'static str {
    match v {
        Version::HTTP_3 => "h3",
        Version::HTTP_2 => "h2",
        _ => "h1",
    }
}

/// Browser families that ship HTTP/3 and are expected to upgrade once Alt-Svc
/// is advertised. Excludes Safari and anything that doesn't look like a
/// mainstream browser.
pub fn ua_expects_h3(ua: Option<&str>) -> bool {
    let Some(ua) = ua else { return false };
    let ua = ua.to_ascii_lowercase();
    // Obvious non-browser agents never "should" speak h3.
    if ua.contains("bot")
        || ua.contains("curl")
        || ua.contains("wget")
        || ua.contains("python")
        || ua.contains("go-http")
        || ua.contains("headless")
    {
        return false;
    }
    ua.contains("firefox")
        || ua.contains("edg/")
        || ua.contains("chrome")
        || ua.contains("chromium")
}

/// The UA names a browser that sends the Fetch-Metadata tuple on its `fetch()`
/// requests, so `fetch_metadata_penalty` (and v21's mirror) may judge it.
/// `Sec-Fetch-Dest` arrived in Chromium 80 (76-79 send Site, Mode and User);
/// below 80, TLS rules judge a naive scraper's old Chrome UA over TCP. Desktop
/// Firefox is judged at every version: no TLS rule judges a Firefox UA below
/// 115, and Firefox/78 is a common scraper UA. The Gecko forks left out send no
/// tuple (SeaMonkey 2.53; Waterfox Classic and G2 and KaiOS, on Gecko below 90)
/// or are untested (Servo, Basilisk; UXP keeps it behind
/// `network.http.secfetch.enabled`, which Pale Moon 35 turns on).
pub(crate) fn fetch_metadata_judged(ua: Option<&str>) -> bool {
    let Some(ua) = ua.filter(|_| ua_expects_h3(ua)) else {
        return false;
    };
    match crate::stack_fp::ua_family(ua) {
        Some(crate::stack_fp::Family::Chromium) => ua_major(ua, "Chrome/")
            .or_else(|| ua_major(ua, "Chromium/"))
            .is_some_and(|major| major >= 80),
        Some(crate::stack_fp::Family::Firefox) => {
            !crate::stack_fp::gecko_fork(ua)
                && !ua.contains("SeaMonkey/")
                && !ua.to_ascii_lowercase().contains("kaios")
                && !(ua.contains("Waterfox/")
                    && ua_major(ua, "Firefox/").is_none_or(|major| major < 90))
        }
        _ => false,
    }
}

/// A Chromium User-Agent: `Chrome/` and not `Firefox/`. Edge, Brave, Opera,
/// Samsung Internet and Android WebView carry it; Safari and the iOS shells
/// (CriOS, EdgiOS, FxiOS) do not.
pub(crate) fn chromium_ua(ua: Option<&str>) -> bool {
    ua.is_some_and(|ua| ua.contains("Chrome/") && !ua.contains("Firefox/"))
}

/// Path MTU from the advertised MSS, and whether it is reduced: the same
/// arithmetic the sniffer's `*_VPN` labels use (`p0f_fp::path_mtu`). `ip` must
/// be canonical: an IPv4-mapped peer's SYN crossed the wire as IPv4.
pub fn mtu_from_mss(mss: u16, ip: IpAddr) -> (u16, bool) {
    crate::p0f_fp::path_mtu(mss, ip.is_ipv6())
}

/// Gather every server-side signal for a connection. `version` is the HTTP
/// version of the `/me` request itself (the protocol seam); over HTTP/3,
/// `quic_dcid` is its connection's original Destination Connection ID
/// (`h3_server::OrigDstCid`).
#[allow(clippy::too_many_arguments)]
pub fn collect_server_signals(
    fp: &P0fFp,
    geo: &GeoDb,
    asn_db: &crate::asn::AsnDb,
    addr: SocketAddr,
    version: Version,
    quic_dcid: Option<&[u8]>,
    user_agent: Option<&str>,
    h3_seen: bool,
    honeypot: crate::honeypot::HpSummary,
    http_fp: String,
) -> ServerSignals {
    let protocol = protocol_tag(version);

    // Canonicalize an IPv4-mapped IPv6 peer (::ffff:a.b.c.d) to plain IPv4 so
    // the lookup key matches what the sniffer stored for the v4 wire packet;
    // native IPv6 peers are used as-is (the sniffer fingerprints IPv6 too).
    let ip = canon_ip(addr.ip());
    // Over h3 the port is a UDP one: a TCP SYN with the same number is another
    // socket (a /ws, another tab, a CGNAT neighbour), so an h3 request takes
    // its SYN only from its page load's /ws connections (`apply_sibling_syn`).
    let tcp = version != Version::HTTP_3;
    // Exact (ip,port) match = this connection's own fingerprint; the per-IP
    // fallback may belong to a different client behind the same NAT/CGNAT IP, so
    // it must not drive high-weight rules.
    let fp_exact = tcp && fp.has_exact(ip, addr.port());
    // Stricter gates for the RTT- and MSS-derived rules: an exact SYN record can
    // exist with rtt_us/mss still 0, in which case lookup_rtt_us/lookup_mss fall
    // through to the per-IP fallback (possibly a NAT neighbour's). These ensure the
    // geo-RTT and reduced-MTU penalties only fire on THIS connection's own value.
    let rtt_exact = tcp && fp.rtt_is_exact(ip, addr.port());
    let mss_exact = tcp && fp.mss_is_exact(ip, addr.port());
    // The ClientHello of this request's own transport: JA4q over h3, TCP JA4
    // otherwise. The other transport's record under the same port number is
    // another socket's, and over h3 another flow's on the 4-tuple (a decoy, an
    // earlier connection) another connection's: the QUIC record read is the
    // one under this connection's original DCID.
    let quic = !tcp;
    // One exact lookup, so `ja4_exact` describes the record actually read.
    let ja4_exact_rec = if tcp {
        fp.lookup_ja4_exact(ip, addr.port())
    } else {
        quic_dcid.and_then(|dcid| fp.lookup_ja4q_exact(ip, addr.port(), dcid))
    };
    let ja4_exact = ja4_exact_rec.is_some();
    let tls_marks = ja4_exact_rec.as_ref().map(|r| r.marks);
    let quic_pn_zero = ja4_exact_rec.as_ref().and_then(|r| r.quic_pn_zero);
    let (tls_legacy_suites, tls_non_chromium_suites) = match &ja4_exact_rec {
        Some(r) if tcp => (r.legacy, r.non_chromium_suites),
        _ => (0, false),
    };
    // The TLS reply timing of this TCP connection, beside the hello the
    // listener read on it.
    let relay = (tcp && ja4_exact_rec.is_some())
        .then(|| fp.lookup_relay_exact(ip, addr.port()))
        .flatten();
    let ja4_rec = ja4_exact_rec.or_else(|| fp.lookup_ja4(ip, addr.port(), quic));
    let label = fp.lookup_label(ip, addr.port()).unwrap_or("UNKNOWN");
    let rtt_us = fp.lookup_rtt_us(ip, addr.port());
    let mss = fp.lookup_mss(ip, addr.port());
    let tcp_sig = fp.lookup_sig(ip, addr.port());
    let exact_sig = fp_exact
        .then(|| fp.lookup_exact(ip, addr.port()))
        .flatten()
        .map(|r| r.sig);
    let syn_ip = exact_sig.and_then(|sig| sig.ip);
    let syn_ip_anomaly = exact_sig.and_then(|sig| crate::p0f_fp::ip_layer_anomaly(&sig.ip_ext));
    let syn_fragmented = exact_sig.is_some_and(|sig| sig.fragmented);
    // Hop count only meaningful for a public peer with an exact fingerprint.
    let hops = if is_public_ip(ip) && fp_exact {
        fp.lookup_hops(ip, addr.port())
    } else {
        None
    };
    let (
        ja4,
        tls_grease,
        tls_alpn,
        tls_semantic_issues,
        tls_client_hello_bytes,
        quic_version,
        quic_initial_valid,
    ) = match ja4_rec {
        Some(r) => (
            Some(r.ja4),
            Some(r.has_grease),
            r.alpn,
            r.semantic_issues,
            Some(r.client_hello_bytes),
            r.quic_version,
            r.quic_initial_valid,
        ),
        None => (None, None, Vec::new(), 0, None, None, None),
    };

    // For SCORING, only trust the OS label on an exact match; a fallback label
    // could be a neighbour's OS and wrongly trip the UA/OS-mismatch rule.
    let score_label = if fp_exact { label } else { "UNKNOWN" };
    let (base_score, base_reason, final_label) =
        crate::web_service::verdict_inputs(score_label, user_agent);
    let geo_cc = geo.country_code(ip);
    let geo_rtt_region = geo.rtt_region(ip);
    // Avoid scoring an RTT borrowed from a different connection on the same IP.
    let (geo_delta, geo_reason) = match (
        rtt_us.filter(|_| rtt_exact),
        geo_rtt_region.as_deref().or(geo_cc.as_deref()),
    ) {
        (Some(us), Some(key)) => crate::geo_rtt::rtt_penalty(key, f64::from(us) / 1000.0),
        _ => (0, ""),
    };
    let asn_info = asn_db.lookup(ip).unwrap_or_default();

    let (mtu, mtu_reduced) = match mss {
        // Reduced-MTU tunnel rule keys on this connection's own MSS — require a
        // measured exact MSS (not a NAT-neighbour fallback).
        Some(m) => {
            let (mtu, reduced) = mtu_from_mss(m, ip);
            (Some(mtu), reduced && mss_exact)
        }
        None => (None, false),
    };

    let mut signals = ServerSignals {
        // Canonical (IPv4-mapped `::ffff:` stripped) so the WebRTC-leak compare
        // in `score_client` matches a dotted-quad leaked IP instead of always
        // mismatching on a dual-stack listener.
        ip: ip.to_string(),
        protocol,
        user_agent: user_agent.map(|s| s.to_owned()),
        p0f_label: label.to_owned(),
        base_score,
        base_reason: base_reason.to_owned(),
        final_label: final_label.to_owned(),
        rtt_ms: rtt_us.map(|us| us as f64 / 1000.0),
        geo_cc,
        geo_rtt_region,
        geo_delta,
        geo_reason: geo_reason.to_owned(),
        // Filled by the /me handler from the WebSocket app-RTT store (fail-open:
        // no socket completed ⇒ not measured, scores nothing).
        ws_rtt_ms: None,
        ws_rtt_samples: 0,
        ws_rtt_connections: 0,
        ws_rtt_valid: false,
        ws_tcp_rtt_ms: None,
        ws_tcp_pair_ms: None,
        ws_setup_ms: None,
        ws_stack_rtt_ms: None,
        ws_net_rtt_ms: None,
        ws_pair_gap_ms: None,
        ws_pair_ratio: None,
        ws_stack_excess_ms: None,
        ws_ping: "-",
        ws_pong_late: None,
        // Filled by `web_service::apply_app_rtt`.
        icmp_rtt_ms: None,
        icmp: "-",
        // Set by `merge`.
        relay_leg: None,
        ws_rtt_lagged: false,
        ws_rtt_lag_ms: 0.0,
        ws_setup_lag_ms: 0.0,
        // Filled by `web_service::apply_quic_rtt` (an HTTP/3 POST /me only).
        quic_rtt_ms: None,
        hello_gap_ms: relay
            .and_then(|t| t.hello_gap_us)
            .map(|us| f64::from(us) / 1000.0),
        tls_hidden_rtt_ms: relay
            .and_then(|t| t.hidden_us)
            .map(|us| f64::from(us) / 1000.0),
        // The page's: filled by `web_service::apply_app_rtt`.
        ws_hello_gap_ms: None,
        ws_tls_hidden_rtt_ms: None,
        tls_relay_own: crate::geo_rtt::relay_class(relay.as_ref()),
        tls_relay_page: "-",
        // Filled by `web_service::apply_app_rtt`.
        ws_tcp_window: false,
        mss,
        mtu,
        mtu_reduced,
        tcp_sig,
        syn_ip,
        syn_ip_anomaly,
        syn_fragmented,
        http_fp,
        ja4,
        tls_grease,
        tls_alpn,
        tls_semantic_issues,
        tls_client_hello_bytes,
        quic_version,
        quic_initial_valid,
        quic_pn_zero,
        tls_marks,
        tls_legacy_suites,
        tls_non_chromium_suites,
        // Filled by the /me handler from the page load's `/ws` connections.
        sibling_hello: None,
        quic_tp: None,
        quic_stack: None,
        quic_ext_sorted: None,
        asn: asn_info.number,
        asn_org: asn_info.org,
        datacenter: asn_info.datacenter,
        datacenter_by_name_only: asn_info.by_name_only,
        asn_unlisted: asn_db.unlisted(ip),
        // Filled by the handlers from the reverse-DNS cache (fail-open).
        rdns: None,
        // Shown only, never scored: the matched-block prefix does not
        // distinguish tenancy (GeoLite2-ASN fragments residential ISPs into
        // /29+ micro-blocks). See `asn_penalty`.
        asn_prefix_len: asn_info.prefix_len,
        hops,
        fp_exact,
        rtt_exact,
        ja4_exact,
        // Filled by the /me handler from the (opt-in) DNS-leak probe; the
        // collector has no page token, so default to "no leak observed".
        dns_leak: false,
        dns_resolver_cc: None,
        dns_resolver_hosting: false,
        // Behavioral timing filled by the /me handler from the request tracker.
        req_count_10s: 0,
        req_count_60s: 0,
        cadence_cv: None,
        cadence_mad_ratio: None,
        cadence_autocorr: None,
        mean_gap_ms: 0.0,
        behavior_span_secs: 0.0,
        behavior_samples: 0,
        expected_h3: ua_expects_h3(user_agent),
        h3_enforced: h3_enabled(),
        h3_seen,
        honeypot_loaded: 0,
        honeypot_total: 0,
        honeypot_trap: false,
        honeypot_in_view: false,
        honeypot_css_conflict: false,
        honeypot_css_conflict_unlabelled: false,
        css_pointer: None,
        css_small_screen: None,
        honeypot_order: String::new(),
        honeypot_verdicts: 0,
        h2: None,
        h3: None,
        udp_egress: None,
        udp_egress_same_network: false,
        udp_egress_cc: None,
        udp_egress_v6: None,
        udp_egress_v6_cc: None,
        udp_egress_v6_asn: None,
        udp_egress_v6_org: None,
        udp_egress_v6_hosting: false,
        udp_egress_v6_by_name_only: false,
        // Filled by the /me handler from the request headers (fail-open: empty).
        proxy_headers: Vec::new(),
        proxy_private_client: false,
        // This connection's own TCP timestamp clock frequency — require an exact
        // record with a measured (non-zero) freq, else lookup_ts_freq could fall
        // through to a NAT neighbour's fallback freq. Over h3 only the /ws SYN
        // (`apply_sibling_syn`) supplies it.
        tcp_clock_hz: if tcp && fp.ts_freq_is_exact(ip, addr.port()) {
            fp.lookup_ts_freq(ip, addr.port())
        } else {
            None
        },
        // Filled by `web_service::apply_app_rtt`; the class by `merge`.
        ws_tcp_clock_hz: None,
        ws_tcp_clock_mixed: false,
        tcp_clock_class: "-",
        // Set by `merge`.
        rtt_budget: None,
        // Filled by the /me handler from the request headers (fail-open: false).
        fetch_metadata_missing: false,
        fetch_metadata_conflict: None,
        page_then_me: None,
        ua_ch_platform_mismatch: false,
        client_hints: None,
        ch_chromium_major: None,
        accept_language: None,
        accept_language_absent: false,
        chrome_brand: false,
        sni_host: None,
        json_content_type_invalid: false,
        capture_degraded: fp.capture_degraded(),
    };
    signals.apply_honeypot(honeypot);
    signals
}

impl ServerSignals {
    /// The capture loses packets, maybe this visit's. Not when its SYN and its
    /// round trip are there: a few forged fragments a minute count as loss.
    pub(crate) fn may_have_missed(&self) -> bool {
        self.capture_degraded && !(self.fp_exact && (self.rtt_exact || self.ws_rtt_valid))
    }

    /// This page load's own TCP SYN, from its token-bound WebSocket
    /// connections, for a `/me` without an exact fingerprint of its own (it
    /// came over HTTP/3, or its SYN was missed). Same client: the token, the
    /// address and each connection's exact port. The OS-vs-UA, MTU, hop and
    /// clock rules then judge HTTP/3 visitors as they judge TCP ones.
    pub(crate) fn apply_sibling_syn(&mut self, syn: &crate::p0f_fp::Record) {
        let Ok(ip) = self.ip.parse::<IpAddr>() else {
            return;
        };
        if self.fp_exact {
            return;
        }
        let label = syn.label.as_str();
        let (score, reason, final_label) =
            crate::web_service::verdict_inputs(label, self.user_agent.as_deref());
        self.p0f_label = label.to_owned();
        self.base_score = score;
        self.base_reason = reason.to_owned();
        self.final_label = final_label.to_owned();
        self.fp_exact = true;
        if syn.mss != 0 {
            let (mtu, reduced) = mtu_from_mss(syn.mss, ip);
            self.mss = Some(syn.mss);
            self.mtu = Some(mtu);
            self.mtu_reduced = reduced;
        }
        if syn.sig.opt_len != 0 {
            self.tcp_sig = Some(syn.sig.as_string());
        }
        self.syn_ip = syn.sig.ip;
        self.syn_ip_anomaly = crate::p0f_fp::ip_layer_anomaly(&syn.sig.ip_ext);
        self.syn_fragmented = syn.sig.fragmented;
        self.hops = (is_public_ip(ip) && syn.sig.raw_ttl != 0)
            .then(|| syn.sig.ttl_c.saturating_sub(syn.sig.raw_ttl));
        self.tcp_clock_hz = (syn.ts_freq_hz != 0).then_some(syn.ts_freq_hz);
    }

    /// This page load's TCP ClientHello, from its token-bound WebSocket
    /// connections, for an HTTP/3 `/me`: its own hello is a QUIC one, which no
    /// TCP stack rule judges. Taken only where [`tcp_hello`] judges it (an
    /// `expected_h3` UA, or [`safari_h3_ua`]), so an unjudged one is neither
    /// logged (`ws_hello=`) nor counted as TLS evidence. A TCP `/me` without
    /// its own exact hello stays unjudged.
    pub(crate) fn apply_sibling_hello(&mut self, hello: &SiblingHello) {
        if self.protocol == "h3" && (self.expected_h3 || safari_h3_ua(self)) {
            self.sibling_hello = Some(hello.clone());
        }
    }

    /// Take this page load's decoy results (see [`crate::honeypot`]).
    pub(crate) fn apply_honeypot(&mut self, hp: crate::honeypot::HpSummary) {
        self.honeypot_loaded = hp.loaded;
        self.honeypot_total = hp.total;
        self.honeypot_trap = hp.trap;
        self.honeypot_in_view = hp.in_view;
        self.honeypot_css_conflict = hp.css_conflict;
        self.honeypot_css_conflict_unlabelled = hp.css_conflict_unlabelled;
        self.css_pointer = hp.css_pointer.map(str::to_owned);
        self.css_small_screen = hp.css_small_screen;
        self.honeypot_order = hp.order;
        self.honeypot_verdicts = hp.verdicts;
        (self.udp_egress, self.udp_egress_v6) =
            UdpEgress::pick(&self.ip, hp.udp_egress_v4, hp.udp_egress_v6);
    }

    /// Take this page token's request-timing summary (see [`crate::behavior`]).
    pub(crate) fn set_behavior(&mut self, st: &crate::behavior::BehaviorStats) {
        self.req_count_10s = st.req_count_10s;
        self.req_count_60s = st.req_count_60s;
        self.cadence_cv = st.cadence_cv;
        self.cadence_mad_ratio = st.mad_ratio;
        self.cadence_autocorr = st.autocorr_peak;
        self.mean_gap_ms = st.mean_gap_ms;
        self.behavior_span_secs = st.span_secs;
        self.behavior_samples = st.samples;
    }
}

#[inline]
/// Canonicalize an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4;
/// leave native IPv4/IPv6 unchanged. Ensures the fingerprint lookup key matches
/// the address family the packet sniffer recorded.
fn canon_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// A private, loopback, link-local, or carrier-grade-NAT (100.64.0.0/10) address —
/// i.e. an address that only has meaning inside a private/ISP network. A client IP
/// carried in an HTTP forwarding header that resolves to one of these is a proxy
/// leaking the user's internal address. (Distinct from `!is_public_ip`, which does
/// NOT flag CGNAT.)
pub(crate) fn is_private_or_cgnat(ip: IpAddr) -> bool {
    // Canonicalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) so a mapped private/CGNAT
    // client leaked in a forwarding header isn't missed by the v6 arm.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// HTTP proxy/forwarding-header leak. At a directly-exposed origin (no trusted
/// front proxy), a request that carries
/// `Via`/`X-Forwarded-For`/`Forwarded`/`X-Real-IP`/… reveals an intermediary
/// between the user and the server. A forwarded client IP that parses to a
/// private/CGNAT address is a stronger tell (a proxy leaking the internal
/// client). Purely passive, JS-free, survives TLS/UA impersonation.
/// Weak-additive + fail-open (no such headers ⇒ 0).
fn proxy_penalty(s: &ServerSignals) -> (u32, Vec<String>) {
    proxy_findings(&s.proxy_headers, s.proxy_private_client, s.datacenter)
}

/// [`proxy_penalty`] of a request's forwarding header names
/// (`web_service::proxy_headers_of`): one finding, its reasons in order. v21
/// asks it too.
pub(crate) fn proxy_findings(
    headers: &[String],
    private_client: bool,
    datacenter: bool,
) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons: Vec<String> = Vec::new();
    if !headers.is_empty() {
        score += 6;
        reasons.push(format!(
            "Request carries HTTP forwarding headers (intermediary/proxy present): {}",
            headers.join(", ")
        ));
    }
    // The private/CGNAT-client bonus is suppressed when the connection IP is
    // already a datacenter/hosting network: "datacenter origin + forwarded
    // private client" is a single cloud-proxy observation that `asn_penalty`
    // already scored, and stacking both tips a genuine browser behind a cloud
    // Secure Web Gateway (datacenter exit + XFF with the internal 10.x) into a
    // challenge. On a non-datacenter (e.g. residential-proxy) exit the bonus is
    // independent and still fires.
    if private_client && !datacenter {
        score += 8;
        reasons.push(
            "Forwarded client IP is a private/CGNAT address (proxy leaking internal client)".into(),
        );
    }
    (score, reasons)
}

/// A routable public unicast IP (excludes loopback, RFC1918/ULA private, link-
/// local, and unspecified). Hop-count distance is only meaningful for these.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT
                || (o[0] == 198 && (o[1] & 0xfe) == 18)) // benchmark /15
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.segments()[..2] == [0x2001, 0x0db8]
                || (v6.segments()[0] & 0xfe00) == 0xfc00) // ULA fc00::/7
                && (v6.segments()[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
        }
    }
}

/// What the TURN endpoint saw of the page's WebRTC traffic, beside the HTTP
/// connection's address and network: the inputs of the split-tunnel, IPv6 and
/// WebRTC address rules. `merge` reads it from `ServerSignals`
/// ([`ServerSignals::udp_view`]), v21 keeps its own
/// (`fp_v21::ServerObserved::udp`, `web_service::udp_egress_of`).
#[derive(Debug, Clone, Default)]
pub(crate) struct UdpEgress {
    /// The HTTP connection's address, ASN, organisation and hosting class.
    pub conn: String,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub datacenter: bool,
    /// The connection's IP version's egress, as `ServerSignals::udp_egress`,
    /// `udp_egress_same_network` and `udp_egress_cc`.
    pub udp: Option<String>,
    pub same_network: bool,
    pub cc: Option<String>,
    /// The IPv6 egress beside an IPv4 connection, as `ServerSignals`'
    /// `udp_egress_v6*`.
    pub v6: Option<String>,
    pub v6_cc: Option<String>,
    pub v6_asn: Option<u32>,
    pub v6_org: Option<String>,
    pub v6_hosting: bool,
    pub v6_by_name_only: bool,
}

impl UdpEgress {
    /// A page's egress addresses per IP version (`honeypot::HpSummary`) as
    /// the rules compare them: the connection's own version's, and the IPv6
    /// one beside an IPv4 connection (`ipv6_leak`'s).
    pub(crate) fn pick(
        conn: &str,
        v4: Option<std::net::Ipv4Addr>,
        v6: Option<Ipv6Addr>,
    ) -> (Option<String>, Option<String>) {
        let conn = conn.parse().ok().map(canon_ip);
        let udp = match conn {
            Some(IpAddr::V4(_)) => v4.map(IpAddr::V4),
            Some(IpAddr::V6(_)) => v6.map(IpAddr::V6),
            None => None,
        };
        let v6 = v6.filter(|_| conn.is_some_and(|c| c.is_ipv4()));
        (udp.map(|ip| ip.to_string()), v6.map(|ip| ip.to_string()))
    }
}

impl ServerSignals {
    /// This verdict's [`UdpEgress`].
    pub(crate) fn udp_view(&self) -> UdpEgress {
        UdpEgress {
            conn: self.ip.clone(),
            asn: self.asn,
            asn_org: self.asn_org.clone(),
            datacenter: self.datacenter,
            udp: self.udp_egress.clone(),
            same_network: self.udp_egress_same_network,
            cc: self.udp_egress_cc.clone(),
            v6: self.udp_egress_v6.clone(),
            v6_cc: self.udp_egress_v6_cc.clone(),
            v6_asn: self.udp_egress_v6_asn,
            v6_org: self.udp_egress_v6_org.clone(),
            v6_hosting: self.udp_egress_v6_hosting,
            v6_by_name_only: self.udp_egress_v6_by_name_only,
        }
    }
}

/// The page's WebRTC traffic, seen by the TURN endpoint, left from another
/// public address of the same family than its HTTP connection: a split-tunnel
/// VPN, or a proxy that carries only HTTP. Server-verified. Addresses of one
/// IPv6 /64 are one network (privacy addresses); another family is ordinary
/// dual-stack.
pub(crate) fn udp_egress_split(s: &UdpEgress) -> Option<String> {
    let udp: IpAddr = s.udp.as_deref()?.parse().ok()?;
    let conn: IpAddr = s.conn.parse().ok()?;
    let (udp, conn) = (canon_ip(udp), canon_ip(conn));
    if udp == conn || s.same_network || udp.is_ipv6() != conn.is_ipv6() || !is_public_ip(udp) {
        return None;
    }
    if let (IpAddr::V6(a), IpAddr::V6(b)) = (udp, conn)
        && a.segments()[..4] == b.segments()[..4]
    {
        return None;
    }
    let country =
        s.cc.as_deref()
            .map(|cc| format!(", {cc}"))
            .unwrap_or_default();
    Some(format!(
        "UDP egress {udp}{country} differs from the HTTP connection {conn} (split-tunnel VPN or HTTP-only proxy; server-verified)"
    ))
}

/// The page's WebRTC traffic over IPv6 left from another kind of network than
/// its IPv4 connection: one side is a hosting network, the other an access
/// network. Only IPv4 goes through the VPN or proxy and IPv6 leaves from home,
/// or a browser in a datacenter reaches the server over an IPv4-only proxy.
/// Server-verified, like [`udp_egress_split`]. Two access networks are never
/// compared (dual-stack carriers, 464XLAT, tunnel brokers and dual-WAN offices
/// give the two versions different ASNs), and a hosting class on the IPv6 side
/// must come from a listed hosting ASN, as access ISPs get named like hosters.
pub(crate) fn ipv6_leak(s: &UdpEgress) -> Option<String> {
    let IpAddr::V4(conn) = canon_ip(s.conn.parse().ok()?) else {
        return None;
    };
    let v6: Ipv6Addr = s.v6.as_deref()?.parse().ok()?;
    let seg = v6.segments();
    // Teredo (2001::/32) and 6to4 (2002::/16) carry IPv6 over IPv4: their
    // path is the IPv4 one.
    if !is_public_ip(IpAddr::V6(v6)) || seg[..2] == [0x2001, 0] || seg[0] == 0x2002 {
        return None;
    }
    let known = |n: Option<u32>| n.filter(|n| *n != 0);
    let (asn, v6_asn) = (known(s.asn)?, known(s.v6_asn)?);
    if asn == v6_asn || s.datacenter == s.v6_hosting || (s.v6_hosting && s.v6_by_name_only) {
        return None;
    }
    let org = s.asn_org.clone().unwrap_or_else(|| format!("AS{asn}"));
    let v6_org = s.v6_org.clone().unwrap_or_else(|| format!("AS{v6_asn}"));
    let cc = s
        .v6_cc
        .as_deref()
        .map(|cc| format!(", {cc}"))
        .unwrap_or_default();
    Some(if s.datacenter {
        format!(
            "IPv6 traffic leaves from {v6} ({v6_org}{cc}), an access network, while the IPv4 connection {conn} comes from a hosting network ({org}): the two IP versions take different paths, as when only IPv4 goes through a VPN or proxy (server-verified)"
        )
    } else {
        format!(
            "IPv6 traffic leaves from {v6} ({v6_org}{cc}), a hosting network, while the IPv4 connection {conn} comes from an access network ({org}): the two IP versions take different paths, as when a browser in a datacenter uses an IPv4-only proxy or VPN (server-verified)"
        )
    })
}

/// Network-distance penalty. A *public* peer that is only a couple of network
/// hops from the server is physically co-located with it — i.e. a proxy/VPN/cloud
/// exit running in the same datacenter, not a real residential client (those are
/// typically 8–20 hops away). Independent corroboration of the geo-RTT and
/// datacenter-ASN checks (a packet can't fake its hop count to the server).
fn hops_penalty(s: &ServerSignals) -> (u32, &'static str) {
    hop_finding(s.hops, s.fp_exact)
}

/// [`hops_penalty`] of a public peer's hop count, read from its own exact SYN
/// (`exact`). v21 asks it too.
pub(crate) fn hop_finding(hops: Option<u8>, exact: bool) -> (u32, &'static str) {
    if !exact {
        return (0, ""); // fallback fingerprint — could be another NAT client
    }
    match hops {
        Some(h) if h <= 3 => (
            12,
            "Peer is ~0–3 network hops away (co-located proxy/VPN/cloud exit)",
        ),
        _ => (0, ""),
    }
}

fn geo_rtt_key(s: &ServerSignals) -> Option<&str> {
    s.geo_rtt_region.as_deref().or(s.geo_cc.as_deref())
}

/// WebSocket app-layer RTT penalty: the actively-measured L7 round-trip compared
/// against the claimed country and the geo floor (see
/// [`crate::geo_rtt::app_rtt_penalty`]); over the h3 per-IP baseline also its
/// moderate gap tier. The gap over a trusted baseline, which unmasks a
/// TCP-terminating proxy, is `relay_leg_finding`'s.
fn app_rtt_penalty(s: &ServerSignals) -> (u32, &'static str) {
    if !s.ws_rtt_valid {
        return (0, "");
    }
    // Its tiers judge latency against the country, which is what geo-RTT
    // judges: when geo already fired, one observation yields one finding.
    if s.geo_delta > 0 {
        return (0, "");
    }
    let (tcp_ms, tcp_trusted, pairs) = app_rtt_baseline(s);
    crate::geo_rtt::app_rtt_penalty(
        geo_rtt_key(s),
        s.ws_rtt_ms,
        tcp_ms,
        tcp_trusted,
        s.ws_setup_ms,
        s.ws_rtt_samples,
        pairs,
    )
}

/// The network leg hidden behind the TCP handshake (`network.relay_leg`,
/// [`crate::geo_rtt::relay_leg`]): the app RTT's gap tiers over a trusted
/// baseline only. Promoted to the strong geo weight when the app RTT itself is
/// past the country's allowance.
fn relay_leg_finding(
    s: &ServerSignals,
    beside_geo: bool,
    app_rtt_extreme: bool,
) -> Option<(u32, String, crate::geo_rtt::RelayLeg)> {
    if !s.ws_rtt_valid {
        return None;
    }
    let (tcp_ms, true, pairs) = app_rtt_baseline(s) else {
        return None;
    };
    let (points, reason, leg) = crate::geo_rtt::relay_leg(
        geo_rtt_key(s),
        s.ws_rtt_ms,
        tcp_ms,
        s.ws_setup_ms,
        s.ws_rtt_samples,
        pairs,
        beside_geo,
        s.ws_stack_rtt_ms.is_some(),
        s.ws_ping,
    )?;
    let points = if app_rtt_extreme {
        points.max(crate::geo_rtt::HIGH_GEO_RTT_PENALTY)
    } else {
        points
    };
    Some((points, reason, leg))
}

/// The app RTT's handshake baseline, whether it is trusted, and what the
/// pings add to it.
fn app_rtt_baseline(s: &ServerSignals) -> (Option<f64>, bool, crate::geo_rtt::WsPairs) {
    // Baseline trust: the page load's own agreeing /ws handshakes (the high one
    // of a pair: the smaller gap) or an exact TCP handshake RTT (`rtt_exact`)
    // of this connection are fully trusted. A NAT neighbour's fallback would
    // otherwise fabricate a gap, so it is normally rejected — EXCEPT over
    // HTTP/3, which has no TCP handshake of its own: there the peer's per-IP
    // page-load RTT (`rtt_ms`) is an UNTRUSTED baseline, and `app_rtt_penalty`
    // restricts H3 to the moderate tier with a non-local-baseline guard. Any
    // other non-exact case stays unbaselined (geo-floor fallback only).
    // (`fp_exact` is NOT sufficient: the RTT lookup can fall back even when the
    // SYN fingerprint is exact.)
    let agreed = ws_tcp_agreed(s);
    let (tcp_ms, tcp_trusted) = if let Some((_, high)) = agreed {
        (Some(high), true)
    } else if s.rtt_exact {
        (s.rtt_ms, true)
    } else if s.protocol == "h3" {
        (s.rtt_ms, false)
    } else {
        (None, false)
    };
    // The pings' net app RTT holds over every baseline, the pairing only
    // beside the three handshakes it pairs with (not a pair of two).
    let paired = agreed.is_some() && s.ws_tcp_rtt_ms.is_some();
    let pairs = crate::geo_rtt::WsPairs {
        net_app_ms: s.ws_net_rtt_ms,
        gap_ms: s.ws_pair_gap_ms.filter(|_| paired),
        ratio: s.ws_pair_ratio.filter(|_| paired),
        lag_ms: s.ws_rtt_lag_ms,
        setup_lag_ms: s.ws_setup_lag_ms,
    };
    (tcp_ms, tcp_trusted, pairs)
}

/// The page load's own exact /ws handshake RTTs when at least two agree: the
/// median of three as `(m, m)`, else the two captured ones as `(low, high)`.
pub(crate) fn ws_tcp_agreed(s: &ServerSignals) -> Option<(f64, f64)> {
    if !s.ws_rtt_valid {
        return None;
    }
    s.ws_tcp_rtt_ms.map(|m| (m, m)).or(s.ws_tcp_pair_ms)
}

/// [`crate::rtt_budget`] from this client's own round trips: the page's /ws
/// app RTT, raised to the scorers' handshake ladder (the agreeing /ws
/// handshakes, the connection's exact handshake, the judged QUIC RTT) when
/// that is longer. Only beside the app RTT: a TCP-terminating relay (a SOCKS
/// or CONNECT proxy, a browser "VPN") hides its client's leg from every
/// handshake, not from the pings. Never the per-IP fallback. `None` when one
/// of them, or the exit's own ICMP echo, undercuts the GeoIP country's floor:
/// the exit is then not where GeoIP puts it (a VPN's "virtual location").
fn rtt_budget(s: &ServerSignals) -> Option<crate::rtt_budget::RttBudget> {
    let cc = s.geo_cc.as_deref()?;
    let profile = geo_rtt_key(s)?;
    let app = s.ws_net_rtt_ms.or(s.ws_rtt_ms).filter(|_| s.ws_rtt_valid)?;
    let handshake = ws_tcp_agreed(s)
        .map(|(_, high)| (high, "ws_tcp"))
        .or(s.rtt_ms.filter(|_| s.rtt_exact).map(|rtt| (rtt, "tcp")))
        .or(quic_rtt_judged(s).map(|(min, _)| (min, "quic")));
    if [Some(app), handshake.map(|(rtt, _)| rtt), s.icmp_rtt_ms]
        .iter()
        .flatten()
        .any(|&rtt| crate::geo_rtt::rtt_below_floor(profile, rtt))
    {
        return None;
    }
    let (rtt, source) = match handshake {
        Some(h) if h.0 >= app => h,
        _ => (app, "app"),
    };
    crate::rtt_budget::budget(cc, profile, rtt, source)
}

/// Geo penalty from the exact, token-bound WebSocket TCP flow. This closes the
/// HTTP/3 seam: `/me` itself has no TCP handshake, but `/ws` does, and its exact
/// RTT is stronger than the per-IP fallback displayed on an H3 request. It
/// supersedes the `/me` handshake (`merge` clears `geo_delta`).
fn ws_tcp_geo_penalty(s: &ServerSignals) -> (u32, String) {
    let (Some(cc), Some((low, high))) = (geo_rtt_key(s), ws_tcp_agreed(s)) else {
        return (0, String::new());
    };
    let source = if s.ws_tcp_rtt_ms.is_some() {
        "WebSocket TCP"
    } else {
        "WebSocket TCP pair"
    };
    match crate::geo_rtt::agreed_rtt_penalty(cc, low, high) {
        (0, _) => (0, String::new()),
        (delta, reason) => (delta, format!("{source} {reason}")),
    }
}

/// The h3 connection's own QUIC RTT where it stands in for the page's /ws
/// handshakes: beside a valid /ws batch of which fewer than two agreed.
/// Never without the batch (GET /me), never over agreeing handshakes, nor
/// once the batch is old enough for them to have aged out.
fn quic_rtt_judged(s: &ServerSignals) -> Option<(f64, f64)> {
    s.quic_rtt_ms.filter(|_| {
        s.protocol == "h3" && s.ws_rtt_valid && s.ws_tcp_window && ws_tcp_agreed(s).is_none()
    })
}

fn quic_rtt_geo_penalty(s: &ServerSignals) -> (u32, String) {
    let (Some(cc), Some((min, smoothed))) = (geo_rtt_key(s), quic_rtt_judged(s)) else {
        return (0, String::new());
    };
    match crate::geo_rtt::quic_rtt_penalty(cc, min, smoothed) {
        (0, _) => (0, String::new()),
        (delta, reason) => (delta, format!("QUIC {reason}")),
    }
}

/// When exact WS TCP capture is absent over H3, require two independent breaches:
/// the untrusted per-IP TCP fallback and this client's token-bound setup RTT
/// (capped by its app RTT).
fn h3_fallback_setup_extreme(s: &ServerSignals) -> bool {
    s.geo_delta == 0
        && s.protocol == "h3"
        && s.ws_rtt_valid
        && s.ws_tcp_rtt_ms.is_none()
        && s.ws_tcp_pair_ms.is_none()
        && matches!(
            (
                geo_rtt_key(s),
                s.rtt_ms,
                s.ws_setup_ms,
                s.ws_net_rtt_ms.or(s.ws_rtt_ms),
            ),
            (Some(cc), Some(tcp), Some(setup), Some(app))
                if crate::geo_rtt::fallback_tcp_setup_above_ceiling(
                    cc,
                    tcp,
                    setup,
                    app,
                    s.ws_rtt_samples,
                    s.ws_rtt_lag_ms,
                    s.ws_setup_lag_ms,
                )
        )
}

fn high_app_rtt_detected(s: &ServerSignals) -> bool {
    s.ws_rtt_valid
        && crate::geo_rtt::app_geo_extreme(
            geo_rtt_key(s),
            s.ws_net_rtt_ms.or(s.ws_rtt_ms),
            ws_tcp_agreed(s)
                .map(|(_, high)| high)
                .or(if s.rtt_exact { s.rtt_ms } else { None }),
            s.ws_setup_ms,
            s.ws_rtt_samples,
            s.ws_rtt_lag_ms,
            s.ws_setup_lag_ms,
        )
}

/// The strong RTT tier, which the timezone bonus corroborates: this client's
/// own measurements only. The h3 per-IP fallback (`h3_fallback_setup_extreme`)
/// may be a NAT neighbour's handshake, so it never counts here.
fn high_geo_rtt_detected(s: &ServerSignals) -> bool {
    let agreed = ws_tcp_agreed(s);
    geo_rtt_key(s).is_some_and(|cc| {
        (s.rtt_exact
            && agreed.is_none()
            && s.rtt_ms
                .is_some_and(|rtt| crate::geo_rtt::rtt_above_ceiling(cc, rtt)))
            || agreed.is_some_and(|(low, _)| crate::geo_rtt::rtt_above_ceiling(cc, low))
            || quic_rtt_judged(s)
                .is_some_and(|(min, _)| crate::geo_rtt::quic_rtt_above_ceiling(cc, min))
            || high_app_rtt_detected(s)
    })
}

/// DNS-leak penalty: the client's recursive resolver geolocates to a different
/// country than the connection IP — a hallmark of a VPN/proxy whose DNS leaks to
/// the user's real-ISP resolver (or vice-versa). Moderate weight: some users
/// legitimately use a foreign DNS resolver, so it contributes rather than blocks.
fn dns_penalty(s: &ServerSignals) -> (u32, &'static str) {
    // Country mismatch is the strongest tell (already carved out for public
    // resolvers upstream in `apply_dns_leak`). Otherwise a same-country resolver
    // sitting in a hosting/VPN ASN (and not a public resolver) is a weaker
    // tunnel-DNS tell. Mutually exclusive so the two never double-count.
    if s.dns_leak {
        (
            15,
            "DNS resolver in a different country than the connection IP (VPN/proxy DNS leak)",
        )
    } else if s.dns_resolver_hosting {
        (
            8,
            "DNS resolver in a hosting/VPN network rather than an ISP (possible tunnel DNS)",
        )
    } else {
        (0, "")
    }
}

/// The invalid-Content-Type finding, worded once for both scorers so the
/// homepage shows it once.
pub(crate) const JSON_CONTENT_TYPE_REASON: &str =
    "Browser observation POST used an invalid JSON Content-Type";

/// No `Sec-Fetch-*` header at all.
pub(crate) const FETCH_METADATA_MISSING_REASON: &str =
    "Browser UA sent no Fetch-Metadata (Sec-Fetch-*) headers (spoofed non-browser client)";
/// A navigation's tuple on `GET /me`: a person who opened the URL, or a
/// client (curl_cffi's profiles) that sends navigation headers everywhere.
pub(crate) const FETCH_METADATA_NAVIGATION_REASON: &str = "Browser UA sent a navigation's Fetch-Metadata (Sec-Fetch-Mode: navigate) where the page sends a same-origin fetch(): someone opened /me directly, or a client sends navigation headers on every request";
/// A navigation's tuple on a POST, which no navigation to `/me` sends.
pub(crate) const FETCH_METADATA_NAVIGATION_POST_REASON: &str = "Browser UA sent a navigation's Fetch-Metadata (Sec-Fetch-Mode: navigate) on a POST, which only the page's own fetch() sends (Fetch-Metadata set by a non-browser client)";
/// Any other shape: a partial tuple (Chromium 76-79 had no `Sec-Fetch-Dest`,
/// Node's fetch sends a lone `Sec-Fetch-Mode: cors`), another site or mode.
pub(crate) const FETCH_METADATA_OTHER_REASON: &str = "Browser UA sent Fetch-Metadata other than the same-origin fetch() tuple the page sends (Sec-Fetch-Site/Mode/Dest): a partial tuple, another site or another mode";
/// Part of the tuple, on the page request
/// (`web_service::page_fetch_metadata_flags`): Chromium 80+ and Firefox 90+
/// send all three on every request, Node's fetch a lone `Sec-Fetch-Mode`.
pub(crate) const FETCH_METADATA_PARTIAL_REASON: &str = "Browser UA sent only part of the Fetch-Metadata tuple (browsers send Sec-Fetch-Site, Sec-Fetch-Mode and Sec-Fetch-Dest together; Fetch-Metadata set by a non-browser client)";
/// Fetch Metadata §2.4: browsers send `Sec-Fetch-User` on navigations only.
pub(crate) const FETCH_USER_OFF_NAVIGATION_REASON: &str = "Browser UA sent Sec-Fetch-User on a non-navigation request (Fetch-Metadata set by a non-browser client)";
/// Fetch: browsers send `Origin` on every request that is not GET or HEAD.
pub(crate) const POST_WITHOUT_ORIGIN_REASON: &str = "Browser UA sent a POST without an Origin header beside Sec-Fetch-* (Fetch-Metadata set by a non-browser client)";

/// The one Fetch-Metadata finding of a request, worded once for both scorers:
/// the shape sent instead of the tuple or the header contradicting it
/// (`web_service::fetch_metadata_flags`), else the missing tuple.
pub(crate) fn fetch_metadata_finding(
    missing: bool,
    conflict: Option<&'static str>,
) -> Option<&'static str> {
    conflict.or_else(|| missing.then_some(FETCH_METADATA_MISSING_REASON))
}

/// Fetch-Metadata check. Every Chromium 80+ and Firefox 90+ browser attaches
/// the full `Sec-Fetch-Site`/`-Mode`/`-Dest` tuple to *every* request,
/// including `fetch()`/XHR — they are browser-controlled forbidden headers a
/// page cannot forge. The probe's requests carry same-origin/cors/empty; a
/// request under such a UA with none, a navigation's (`/me` opened directly,
/// or a client sending navigation headers everywhere) or another shape gets
/// 10, and so does one that sends the tuple beside headers no browser pairs
/// with it (set by hand). The page request is judged as a navigation
/// (`web_service::page_fetch_metadata_flags`). Only under a UA
/// `fetch_metadata_judged` accepts.
fn fetch_metadata_penalty(s: &ServerSignals) -> (u32, &'static str) {
    if s.ua_ch_platform_mismatch {
        return (
            25,
            "UA-CH platform contradicts the HTTP User-Agent OS (spoofed request identity)",
        );
    }
    if s.expected_h3 && s.json_content_type_invalid {
        return (10, JSON_CONTENT_TYPE_REASON);
    }
    if fetch_metadata_judged(s.user_agent.as_deref())
        && let Some(reason) =
            fetch_metadata_finding(s.fetch_metadata_missing, s.fetch_metadata_conflict)
    {
        (10, reason)
    } else {
        (0, "")
    }
}

/// TCP timestamp clock-frequency plausibility. Real OS timestamp clocks run at a
/// handful of well-known rates (Linux 100/250/300/1000 Hz, macOS 1000 Hz; Windows
/// sends no timestamp). A wildly out-of-range frequency on a captured timestamp is
/// a crafted/emulated stack tell. Deliberately conservative:
///   * only when the RTT was ≥30 ms (the derivation `(ackTSval−synTSval)/RTT` is
///     noisy at low RTT — this avoids false positives from measurement jitter), and
///   * only for clearly-impossible values (outside 40–2500 Hz), so real 100/250/
///     300/1000 Hz stacks (and their noisy measurements) never trip it.
///
/// Weak additive; fail-open when no timestamp was captured.
fn ts_freq_penalty(s: &ServerSignals) -> (u32, &'static str) {
    let reliable = s.rtt_ms.map(|r| r >= 30.0).unwrap_or(false);
    match s.tcp_clock_hz {
        Some(hz) if reliable && hz != 0 && !(40..=2500).contains(&hz) => (
            6,
            "TCP timestamp clock frequency implausible for a real OS (crafted/emulated stack)",
        ),
        _ => (0, ""),
    }
}

/// A connection's own TCP timestamp clock: its exact handshake's
/// (`rtt_exact`), never the `/ws` stand-in `apply_sibling_syn` copies.
pub(crate) fn own_clock(
    hz: Option<u16>,
    rtt_exact: bool,
    rtt_ms: Option<f64>,
) -> Option<(u16, ClockClass)> {
    let hz = hz.filter(|_| rtt_exact)?;
    let rtt_us = (rtt_ms? * 1000.0) as u32;
    Some((hz, crate::p0f_fp::clock_class(hz, rtt_us)?))
}

/// The clock rate the page load's three `/ws` SYNs agreed on, each already
/// read over 50 ms or more.
fn ws_clock(s: &ServerSignals) -> Option<(u16, ClockClass)> {
    s.ws_tcp_clock_hz.map(|hz| (hz, ClockClass::of_hz(hz)))
}

/// The class of the page load's TCP timestamp clock readings, own connection
/// and `/ws`: `mixed` when the `/ws` SYNs disagree or the two readings differ
/// in class (a middlebox that terminates only some connections), else the
/// class of whichever reading there is; `-` without one. Logged for every
/// verdict; [`clock_relay`] also needs the `/ws` reading.
pub(crate) fn load_clock_class(s: &ServerSignals) -> &'static str {
    let own = own_clock(s.tcp_clock_hz, s.rtt_exact, s.rtt_ms);
    match (own, ws_clock(s)) {
        _ if s.ws_tcp_clock_mixed => "mixed",
        (Some((_, own)), Some((_, ws))) if own != ws => "mixed",
        (Some((_, class)), _) | (None, Some((_, class))) => class.as_str(),
        (None, None) => "-",
    }
}

/// Chromium UA tokens of devices that send the X11 desktop UA or run kernels
/// older than desktop Linux's: ChromeOS, Android tablets in desktop mode, TVs,
/// Chromecast, Fire tablets, Samsung DeX.
const OLD_KERNEL_UA_TOKENS: &[&str] = &[
    "CrOS",
    "Android",
    "SmartTV",
    "SMART-TV",
    "Tizen",
    "Web0S",
    "CrKey",
    "HbbTV",
    "Silk/",
    "SamsungBrowser/",
];

/// A TCP connection whose timestamps tick with jiffies, as Linux before 4.13
/// does, under a page that reports an x86-64 desktop Linux Chromium 120+:
/// Chrome's Linux floor (Ubuntu 18.04, Debian 10, Fedora 39, openSUSE 15.5)
/// runs 4.13+ kernels, which tick every 1 ms, so another, older machine opened
/// the connection. Android tablets in desktop mode send the same UA and `Linux`
/// platform hint on 4.4/4.9 kernels, so the page's own report of an x86-64
/// desktop is a premise here. After the page reported (`enforce_h3`), never on
/// the first paint. The page load's three `/ws` SYNs decide, each read over 50
/// ms or more: one handshake's reading is not jitter-proof (a 1 ms clock can
/// read 321-382 Hz when a queue holds the ACKs back), and on a path under 50 ms
/// the own handshake reads only when stretched. The own reading can only veto
/// ([`load_clock_class`]).
pub(crate) fn clock_relay(
    server: &ServerSignals,
    client: Option<&ClientSignals>,
    enforce_h3: bool,
) -> Option<String> {
    let c = client.filter(|c| enforce_h3 && c.js.reported)?;
    old_kernel_relay(&OldKernelRelay {
        ua: server.user_agent.as_deref()?,
        p0f_label: &server.p0f_label,
        hint_mismatch: server.ua_ch_platform_mismatch,
        platform: c.js.platform.as_deref()?,
        worker_platform: c.contexts.worker.as_ref().map(|w| w.platform.as_str()),
        touch: c.js.max_touch_points != 0,
        uach: &c.uach,
        own: own_clock(server.tcp_clock_hz, server.rtt_exact, server.rtt_ms),
        ws: server
            .ws_tcp_clock_hz
            .filter(|_| !server.ws_tcp_clock_mixed),
    })
}

/// What [`old_kernel_relay`] judges, from either scorer's inputs.
pub(crate) struct OldKernelRelay<'a> {
    pub ua: &'a str,
    pub p0f_label: &'a str,
    /// Sec-CH-UA-Platform contradicts the User-Agent.
    pub hint_mismatch: bool,
    /// navigator.platform in the page, and in its worker if one answered.
    pub platform: &'a str,
    pub worker_platform: Option<&'a str>,
    pub touch: bool,
    pub uach: &'a str,
    /// The connection's own reading ([`own_clock`]) and the rate the three
    /// `/ws` SYNs agreed on.
    pub own: Option<(u16, ClockClass)>,
    pub ws: Option<u16>,
}

/// The rule of [`clock_relay`]; v21 asks it too.
pub(crate) fn old_kernel_relay(i: &OldKernelRelay) -> Option<String> {
    let major = ua_major(i.ua, "Chrome/")?;
    let desktop_linux_ua = chromium_ua(Some(i.ua))
        && i.ua.contains("(X11; Linux x86_64)")
        && !OLD_KERNEL_UA_TOKENS.iter().any(|t| i.ua.contains(t))
        && major >= 120
        && !i.hint_mismatch
        && i.p0f_label.starts_with("UNIX_");
    let x86_64 = |platform: &str| platform == "Linux x86_64";
    let page_reports_x86_64 = x86_64(i.platform)
        && !i.touch
        && i.uach.split(':').next() == Some("x86")
        && i.worker_platform.is_none_or(x86_64);
    let ws_hz =
        i.ws.filter(|&hz| ClockClass::of_hz(hz) == ClockClass::Jiffies)?;
    let hz = match i.own {
        Some((hz, ClockClass::Jiffies)) => hz,
        Some(_) => return None,
        None => ws_hz,
    };
    if !desktop_linux_ua || !page_reports_x86_64 {
        return None;
    }
    Some(format!(
        "Relay between the browser and us: the TCP connection came from a system whose TCP timestamps tick at {hz} Hz, as Linux kernels before 4.13 do, older than any Linux that Chrome {major} supports"
    ))
}

/// Page-token samples the cadence rule needs. A real page load stays below it
/// (`honeypot::a_real_page_load_stays_below_the_cadence_floor`).
pub(crate) const CADENCE_MIN_SAMPLES: u32 = 10;

/// Behavioral request-timing anomaly score (no static data — pure traffic shape):
///   * **robotic cadence** — a *sustained* metronomic request pattern (low
///     coefficient of variation at human-scale spacing over ≥30 s) = automated
///     polling/beaconing. Page-load bursts (tiny mean gap, short span) and the
///     probe's brief poll are excluded by the span/mean-gap floors.
///   * **sustained crawl rate** / **burst flood** — request volumes no human
///     session produces.
fn behavior_penalty(s: &ServerSignals) -> (u32, Vec<&'static str>) {
    let mut score = 0u32;
    let mut reasons: Vec<&'static str> = Vec::new();

    if s.behavior_samples >= CADENCE_MIN_SAMPLES
        && s.behavior_span_secs >= 30.0
        && s.mean_gap_ms >= 1000.0
    {
        // Three independent ways to reach the same "metronomic/periodic" conclusion;
        // OR-combined so they never triple-count. MAD resists outlier-injected CV
        // padding; autocorrelation exposes a hidden schedule under jitter.
        let cv_hit = s.cadence_cv.is_some_and(|cv| cv < 0.15);
        let mad_hit = s.cadence_mad_ratio.is_some_and(|m| m < 0.10);
        // Autocorrelation must be CORROBORATED by tightness (CV < 0.35): a
        // high-dispersion but periodic HUMAN rhythm (e.g. "skim ~2 s / read ~12 s"
        // alternating → autocorr ≈ 0.83 at lag 2, but CV ≈ 0.71) would otherwise
        // false-positive. A real scheduled beacon has BOTH a hidden period AND
        // low-to-moderate overall dispersion; this keeps only that intersection.
        let ac_hit =
            s.cadence_autocorr.is_some_and(|a| a > 0.6) && s.cadence_cv.is_some_and(|cv| cv < 0.35);
        if cv_hit || mad_hit || ac_hit {
            score += 18;
            reasons.push("Robotic request cadence — sustained metronomic/periodic timing (automated polling/beacon)");
        }
    }
    if s.req_count_60s >= 240 {
        score += 15;
        reasons.push("Sustained high request rate (automated crawl)");
    } else if s.req_count_10s >= 100 {
        score += 12;
        reasons.push("Request burst flood");
    }
    (score, reasons)
}

// ===========================================================================
// Scoring.
// ===========================================================================

/// Reduced-MTU contribution. The OS label already turns most tunnels into a
/// `*_VPN` verdict; this only *adds* when the fingerprint looked clean yet the
/// path MTU is clamped — i.e. a tunnel the OS-profile match missed (the more
/// suspicious case). Avoids double-counting an already-VPN label. `merge`
/// and v21 show it only beside independent tunnel evidence
/// ([`confirms_mss_only`]).
pub(crate) fn mtu_penalty(mtu_reduced: bool, final_label: &str) -> (u32, &'static str) {
    if mtu_reduced && !final_label.contains("VPN") {
        (
            8,
            "Reduced path MTU (tunnel encapsulation), alongside other tunnel evidence",
        )
    } else {
        (0, "")
    }
}

/// Worded once for both scorers. The server knows only that no request of the
/// page arrived over h3, not why, and real people land here too (on VPNs, on a
/// home-routed roaming SIM, in Edge on Windows).
pub(crate) const NO_H3_REASON: &str = "Browser UA did not switch to HTTP/3 on this page (UDP/443 blocked on the network, QUIC turned off in the browser, or a proxy in between)";

/// HTTP/3 enforcement. Gated by [`h3_enabled`]: a real-browser UA that did not
/// use h3 for this page after Alt-Svc had a chance to take effect. Kept
/// deliberately weak (+8, anonymity, must combine): UDP/443 is blocked on some
/// enterprise, carrier and VPN paths and QUIC can be turned off by policy,
/// hence the `protocol=="h3"`/`h3_seen` exemptions below.
fn h3_penalty(s: &ServerSignals, enforce: bool) -> (u32, &'static str) {
    // Only meaningful on the /me endpoint, while h3 is enabled, for a UA that
    // claims an h3-capable browser (Chrome/Firefox/Edge/Chromium).
    if !(enforce && s.h3_enforced && s.expected_h3) {
        return (0, "");
    }

    // The first response (the home page) already advertised `Alt-Svc: h3=":443"`,
    // so by the time the probe issues the /me XHR a genuine browser has cached it
    // and upgraded. Two independent proofs of a real browser, either of which
    // clears the penalty:
    //   1. the /me request ITSELF arrived over HTTP/3 (`protocol == "h3"`), or
    //   2. this IP produced an HTTP/3 handshake within the TTL (`h3_seen`) — it
    //      can speak h3 and merely reused a pooled TCP connection for this hop.
    if s.protocol == "h3" || s.h3_seen {
        return (0, "");
    }

    // /me arrived over H1/H2 and no request of this page came over h3. A
    // Chrome/Firefox that received Alt-Svc on the first request usually upgrades;
    // one that does not sits behind a proxy (QUIC/UDP dropped or not implemented),
    // is a non-browser spoofing the UA, or is a person whose network drops UDP/443
    // (carriers, VPNs, enterprise firewalls) or whose browser has QUIC off
    // (QuicAllowed policy). Hence anonymity only, never alone a block.
    (8, NO_H3_REASON)
}

/// Datacenter/hosting-origin penalty. Humans browse from residential, mobile
/// and business-ISP networks, not from hosting ones. A request from a hosting
/// ASN is therefore a strong bot/proxy signal. A *browser*-claiming UA from a
/// datacenter is the strongest form (real browsers rarely run there); a
/// non-browser from a datacenter only corroborates the UA-layer verdict.
/// Fail-open: `datacenter` is only ever true when the ASN DB resolved the IP.
fn asn_penalty(s: &ServerSignals) -> (u32, String) {
    // The ASN's prefix length is not scored: /29 and longer blocks in
    // GeoLite2-ASN routinely contain ordinary residential users.
    if !s.datacenter {
        return (0, String::new());
    }
    let who = s
        .asn_org
        .clone()
        .or_else(|| s.asn.map(|n| format!("AS{n}")))
        .unwrap_or_else(|| "hosting".into());
    if s.expected_h3 {
        (25, format!("Browser UA on a datacenter/hosting IP ({who})"))
    } else {
        (
            10,
            format!("Connection from datacenter/hosting network ({who})"),
        )
    }
}

/// Passive TLS-fingerprint cross-check. Chromium (BoringSSL) injects GREASE
/// values into its ClientHello cipher/extension lists (RFC 8701). A client that
/// claims Chrome/Edge/Brave in its User-Agent yet sent a ClientHello with **no**
/// GREASE is not running Chromium's TLS stack: a naive scraper (Go `net/http`,
/// python-requests, a plain libcurl build) or a Firefox wearing a Chrome UA.
/// Safari sends GREASE too (every captured 15.4-27.0 hello, its WebSocket ones
/// included), so a judged Safari UA (`stack_fp::safari_judged`) is held to the
/// same rule. A Firefox UA is not judged here: the captured Firefox 115-158
/// hellos send no GREASE over TCP, and `stack_fp::ja4_mismatch` checks NSS's
/// own marks instead.
///
/// Fail-open: only fires on a ClientHello [`tcp_hello`] hands it (this
/// connection's own, or over HTTP/3 its page load's `/ws` one); a missed one
/// adds nothing. Note: TLS-impersonation libraries (curl_cffi, utls) DO send
/// GREASE, so this contributing signal catches only naive scrapers; the
/// OS-stack mismatch and h3 checks cover the rest.
fn tls_penalty(ua: &str, expected_h3: bool, hello: &TcpHello<'_>) -> (u32, &'static str) {
    let safari = crate::stack_fp::safari_judged(ua);
    if !(expected_h3 || safari) {
        return (0, "");
    }
    // The GREASE heuristic is TCP-only. Over QUIC/HTTP-3 the ClientHello rides
    // in the QUIC Initial (JA4q, `q…`), and Chrome's carries no TLS GREASE at
    // all: none in ciphers, extensions, groups, key shares or versions (Chrome
    // 113, 120, 131, 142 and 155, full and headless shell). quiche greases the
    // QUIC transport parameters instead (judged by `stack_fp::quic_mismatch`;
    // Safari's QUIC hello greases, which `stack_fp::webkit_quic_mismatch`
    // judges). An HTTP/3 visit is judged by its page load's `/ws` TCP hello
    // instead, which Chromium and Safari grease. Chromium (BoringSSL) has sent
    // GREASE since Chrome 55, and every captured Safari does, so its absence
    // under either UA is a naive-scraper tell. Firefox is excluded: the
    // captured Firefox 115-158 and Tor Browser 15 hellos carry no GREASE at all
    // (`stack_fp::captured`), although NSS has supported it since 3.89.
    if (chromium_ua(Some(ua)) || safari) && !hello.grease {
        return (20, NO_GREASE_REASON);
    }
    (0, "")
}

const NO_GREASE_REASON: &str =
    "Browser UA but TLS ClientHello has no GREASE (non-browser TLS stack / spoofed UA)";

/// TLS max-version downgrade check. Every current mainstream browser
/// (Chrome/Firefox/Safari/Edge) advertises TLS 1.3 in `supported_versions`
/// (0x0304), so its JA4 version field is `13`. A browser-claiming UA whose
/// captured ClientHello tops out below 1.3 (`12`/`11`/`10`) is an old scripted
/// library or an intercepting/downgrading TLS proxy wearing a browser UA.
///
/// Derived with zero extra plumbing: the version is the two chars after the JA4
/// protocol prefix (`t13…`). Only on a hello [`tcp_hello`] hands it, so a
/// per-IP fallback JA4 can't misattribute a neighbour's stack (QUIC is TLS 1.3
/// only), and fail-open (no penalty when no ClientHello was captured). Modest
/// weight — layers with GREASE/JA4/h3.
fn tls_version_penalty(ua: &str, expected_h3: bool, hello: &TcpHello<'_>) -> (u32, &'static str) {
    if !(expected_h3 || crate::stack_fp::safari_judged(ua)) {
        return (0, "");
    }
    match hello.ja4.get(1..3) {
        Some("12") | Some("11") | Some("10") => (
            12,
            "Browser UA but TLS ClientHello max version < 1.3 (spoofed UA / downgrading proxy)",
        ),
        _ => (0, ""),
    }
}

/// The transport-stack parts of a TCP ClientHello under `ua`, in `merge`'s
/// order: no GREASE (20) or else a version below TLS 1.3 (12); a cipher set
/// or library marks of another stack (30, under an `expected_h3` or judged
/// Safari UA; on a `/ws` hello neither ALPN nor ALPS is judged,
/// `stack_fp::ja4_mismatch`); suites of a class no current browser offers
/// (25, `stack_fp::legacy_suites`). v21 judges its hello with the same parts,
/// so both scorers agree on it. Logs nothing (`merge` writes the `tls_spoof`
/// lines).
pub(crate) fn tcp_stack_parts(
    ua: &str,
    expected_h3: bool,
    hello: &TcpHello<'_>,
) -> Vec<(u32, String)> {
    let mut parts = Vec::new();
    let (tdelta, treason) = tls_penalty(ua, expected_h3, hello);
    if tdelta > 0 {
        parts.push((tdelta, treason.into()));
    } else {
        let (tvdelta, tvreason) = tls_version_penalty(ua, expected_h3, hello);
        if tvdelta > 0 {
            parts.push((tvdelta, tvreason.into()));
        }
    }
    if (expected_h3 || crate::stack_fp::safari_judged(ua))
        && let Some(found) = crate::stack_fp::ja4_mismatch(
            ua,
            hello.ja4,
            hello.non_chromium_suites,
            hello.marks,
            hello.own,
        )
    {
        parts.push(found);
    }
    if let Some(found) = crate::stack_fp::legacy_suites(ua, hello.ja4, hello.legacy, expected_h3) {
        parts.push(found);
    }
    parts
}

/// The `tls_spoof` line of a stack part that has one: no GREASE, and the
/// Firefox rule, keyed on the library's marks, so a Firefox release that trips
/// it shows up.
fn log_tls_spoof(server: &ServerSignals, ua: &str, hello: &TcpHello<'_>, reason: &str) {
    if reason == NO_GREASE_REASON {
        eprintln!(
            "tls_spoof ip={} {} rule=no_grease",
            server.ip,
            hello.spoof_fields()
        );
    } else if reason.starts_with("TLS ClientHello is not Firefox's")
        && let (Some(major), Some(marks)) =
            (crate::web_service::ua_major(ua, "Firefox/"), hello.marks)
    {
        eprintln!(
            "tls_spoof ip_prefix={} {} firefox={major} rule={}",
            server
                .ip
                .parse()
                .map_or_else(|_| "-".into(), crate::fp_v21::ip_prefix),
            hello.spoof_fields(),
            if crate::tls_fp::has_alps(marks) {
                "firefox_alps"
            } else {
                "firefox_no_record_size_limit"
            }
        );
    }
}

/// A TCP ClientHello the stack rules judge (see [`tcp_hello`]; v21 builds
/// its own from the same records).
pub(crate) struct TcpHello<'a> {
    pub(crate) ja4: &'a str,
    pub(crate) non_chromium_suites: bool,
    pub(crate) grease: bool,
    pub(crate) marks: Option<u8>,
    pub(crate) legacy: u8,
    /// This connection's own hello, not the page load's `/ws` one.
    pub(crate) own: bool,
}

impl<'a> TcpHello<'a> {
    /// An HTTP/3 page load's `/ws` hello.
    pub(crate) fn sibling(h: &'a SiblingHello) -> Self {
        TcpHello {
            ja4: &h.ja4,
            non_chromium_suites: h.non_chromium_suites,
            grease: h.grease,
            marks: h.marks,
            legacy: h.legacy,
            own: false,
        }
    }

    /// The `tls_spoof` lines' fields: the JA4 judged, and whose hello it was.
    fn spoof_fields(&self) -> String {
        let source = if self.own { "own" } else { "ws" };
        format!("ja4={} hello={source}", self.ja4)
    }
}

/// The TCP ClientHello the stack rules judge: this connection's own exact one,
/// never the per-IP fallback (a neighbour's behind the same NAT IP). Over
/// HTTP/3 the request has none, and its page load's `/ws` hello stands in
/// (`sibling_hello`), only under a UA whose WebSocket hello is known:
/// Chromium's and Firefox's (`expected_h3`) and an iOS Safari 18-27 one's
/// ([`safari_h3_ua`]: iOS 27.0's and an iOS 18 WebKit app's carry the page
/// hello's cipher hash; macOS Safari's is unknown). A TCP request without its
/// own never takes one.
fn tcp_hello(s: &ServerSignals) -> Option<TcpHello<'_>> {
    if s.ja4_exact
        && let Some(ja4) = s.ja4.as_deref().filter(|j| j.starts_with('t'))
    {
        return Some(TcpHello {
            ja4,
            non_chromium_suites: s.tls_non_chromium_suites,
            grease: s.tls_grease != Some(false),
            marks: s.tls_marks,
            legacy: s.tls_legacy_suites,
            own: true,
        });
    }
    s.sibling_hello
        .as_ref()
        .filter(|_| s.protocol == "h3" && (s.expected_h3 || safari_h3_ua(s)))
        .map(TcpHello::sibling)
}

/// A Safari UA whose HTTP/3 hellos were captured (`stack_fp::safari_h3_judged`:
/// iOS and iPadOS 18 and later, its QUIC and `/ws` ones). Over HTTP/3 a
/// macOS Safari, or an iOS 15.4-17 one, is not judged by either.
fn safari_h3_ua(s: &ServerSignals) -> bool {
    s.user_agent
        .as_deref()
        .is_some_and(crate::stack_fp::safari_h3_judged)
}

/// An HTTP/3 request whose `quic_stack` is scored: under an `expected_h3` UA,
/// or [`safari_h3_ua`].
fn quic_stack_scored(s: &ServerSignals) -> bool {
    s.protocol == "h3" && (s.expected_h3 || safari_h3_ua(s))
}

/// Same-connection TLS/HTTP facts that must agree. No fingerprint catalogue is
/// involved: h2/h3 cannot be negotiated unless the ClientHello offered its ALPN,
/// an agreed h2 must then be spoken, and TLS forbids duplicate extensions,
/// invalid PSK dependencies/order, key shares for unoffered groups and a
/// version list without a version. Key-share order and size
/// (`tls_fp::STACK_ISSUES`) are left to [`key_share_penalty`]: a TLS-inspecting
/// proxy's stack can break them under a real browser.
fn tls_semantic_penalty(s: &ServerSignals) -> (u32, &'static str) {
    if !s.ja4_exact {
        return (0, "");
    }
    if h2_agreed_then_h1(s.protocol, &s.tls_alpn) {
        return (
            35,
            "Agreed to HTTP/2 in TLS ALPN, then spoke HTTP/1.1 (a browser ClientHello on another HTTP client)",
        );
    }
    let alpn_matches = match s.protocol {
        "h2" => s.tls_alpn.iter().any(|p| p == "h2"),
        "h3" => s.tls_alpn.iter().any(|p| p.starts_with("h3")),
        _ => true,
    };
    if !alpn_matches {
        return (
            35,
            "Negotiated HTTP protocol was absent from this connection's TLS ALPN offer",
        );
    }
    if s.protocol == "h3" && s.quic_initial_valid == Some(false) {
        return (
            35,
            "QUIC Initial violated minimum-size/CID/packet-number invariants",
        );
    }
    if s.tls_semantic_issues & !crate::tls_fp::STACK_ISSUES != 0 {
        return (
            30,
            "TLS ClientHello violates extension rules (duplicate, PSK order, key share or version list)",
        );
    }
    (0, "")
}

/// Two RFC 8446 4.2.8 MUSTs (RFC 9846 4.3.8): key shares follow
/// supported_groups order, and each has its group's fixed size. No measured
/// stack breaks either (every pinned TCP and QUIC hello; Chrome 155 after a
/// HelloRetryRequest; Firefox ESR 140 and 153 over QUIC), so a hit is not a
/// browser's TLS stack: a script's, or a TLS-inspecting proxy's in front of a
/// browser. A transport-stack part for that reason; no UA gate, like the
/// semantic rule, and this connection's own hello only.
fn key_share_penalty(s: &ServerSignals) -> (u32, &'static str) {
    if !s.ja4_exact {
        return (0, "");
    }
    key_share_part(s.tls_semantic_issues)
}

/// [`key_share_penalty`] on an exact hello's `tls_fp::ISSUE_*` bits, for v21.
pub(crate) fn key_share_part(issues: u8) -> (u32, &'static str) {
    if issues & crate::tls_fp::ISSUE_KEY_SHARE_ORDER != 0 {
        (
            30,
            "TLS key shares out of supported_groups order (an RFC 8446 MUST; not a browser's TLS stack)",
        )
    } else if issues & crate::tls_fp::ISSUE_KEY_SHARE_LENGTH != 0 {
        (
            30,
            "TLS key share of the wrong size for its group (not a browser's TLS stack)",
        )
    } else {
        (0, "")
    }
}

/// HTTP/1.1 on a connection whose own ClientHello offered h2. Both TLS
/// listeners select h2 whenever it is offered, and hyper still serves HTTP/1.1
/// bytes on such a connection, so only a client that ignores the protocol it
/// agreed to arrives here.
pub(crate) fn h2_agreed_then_h1(protocol: &str, alpn: &[String]) -> bool {
    protocol == "h1" && alpn.iter().any(|p| p == "h2")
}

/// `web_service::client_hints_issue`'s GREASE finding. A defect of the
/// header itself, not a contradiction of the UA: the page's own client hints
/// still count beside it.
pub(crate) const GREASE_BRAND_REASON: &str = "Client hints carry a GREASE brand current Chromium cannot produce (the legacy ';Not A Brand' form, or a character or version outside Chromium's set): automation or an extension wrote sec-ch-ua";

const UA_CONFLICT_REASON: &str = "navigator.userAgent conflicts with the HTTP User-Agent header";

pub(crate) const MEDIA_CODECS_REASON: &str = "sec-ch-ua names Google Chrome, but the engine reports no H.264/AAC decoders in the page or in a worker (every Google Chrome build has both)";

/// The six `MediaSource` bits of [`NavigatorView::codecs`], if well formed.
fn codec_bits(s: &str) -> Option<&[u8]> {
    let b = s.as_bytes();
    (b.len() == 6 && b.iter().all(|&x| x == b'0' || x == b'1')).then_some(b)
}

/// A Chromium build without H.264 and AAC sending the "Google Chrome" brand.
/// Every Google-branded build is compiled with `proprietary_codecs`, on every
/// OS; snapshot and distro Chromium are not, and stealth plugins put the
/// Chrome brand on them. The dedicated worker must agree with the page: a
/// page-side `isTypeSupported` wrapper that blocks avc1/mp4a (enhanced-h264ify
/// with H.264 blocked, an init script; a Proxy or `bind` reads as native)
/// leaves the worker at the engine's own answer. MSE must work in the worker
/// (vp9 or av1), or nothing was measured. X11 Linux (Vivaldi ships its codecs
/// separately), CrOS and WebView are out.
pub(crate) fn chromium_posing_as_chrome(brand: bool, ua: &str, page: &str, worker: &str) -> bool {
    let (Some(p), Some(w)) = (codec_bits(page), codec_bits(worker)) else {
        return false;
    };
    brand
        && p[0] == b'0'
        && p[3] == b'0'
        && w[0] == b'0'
        && w[3] == b'0'
        && (w[1] == b'1' || w[5] == b'1')
        && crate::stack_fp::ua_family(ua) == Some(crate::stack_fp::Family::Chromium)
        && !ua.contains("; wv)")
        && (ua.contains("Windows NT") || ua.contains("Macintosh") || ua.contains("Android"))
}

pub(crate) const WINDOWS_FONTS_REASON: &str = "None of the fonts every Windows install has (Segoe UI, Tahoma, Consolas, Lucida Console) render under a Windows User-Agent: the operating system is not Windows";
pub(crate) const MAC_FONTS_REASON: &str = "None of the fonts every macOS install has (Helvetica Neue, Menlo, Geneva, Monaco, Avenir) render under a macOS User-Agent: the operating system is not macOS";

/// A Chromium page under a Windows or macOS User-Agent in which none of that
/// OS's base-install UI and console fonts renders. Blink lays text out with
/// the host's own fonts, so a Linux browser wearing a Windows or Mac UA
/// (stealth's default) has none of them. Names Linux renders with
/// metric-compatible stand-ins (Arial, Helvetica, Times, Courier, Calibri,
/// Cambria) or that ttf-mscorefonts installs are never asked. The probe
/// skips a marker a FontFace names and leaves `checked` empty for Brave, a
/// coarse-only pointer, a forced font family and a page whose FontFaces name
/// every marker. Firefox
/// (resistFingerprinting, font visibility limits), Safari and every iOS
/// browser are out, and so are Xbox Edge (its UA says Windows NT) and the
/// Puffin cloud browser. A fontconfig alias for a marker defeats it.
pub(crate) fn os_fonts_conflict(ua: &str, fonts: &OsFonts, handheld: bool) -> Option<&'static str> {
    if fonts.present
        || handheld
        || crate::stack_fp::ua_family(ua) != Some(crate::stack_fp::Family::Chromium)
        || ua.contains("Xbox")
        || ua.contains("Puffin/")
    {
        return None;
    }
    match fonts.checked.as_str() {
        "windows" if ua.contains("Windows NT") => Some(WINDOWS_FONTS_REASON),
        "mac" if ua.contains("Macintosh") => Some(MAC_FONTS_REASON),
        _ => None,
    }
}

/// A phone, tablet or other handheld by any of its views: the HTTP UA, UA-CH,
/// or an ARM `navigator.platform` (Android's "request desktop site" sends an
/// X11 or Windows UA but keeps that).
pub(crate) fn handheld_platform(
    ua: Option<&str>,
    nav_platform: Option<&str>,
    ua_ch_platform: Option<&str>,
) -> bool {
    ua.is_some_and(|ua| {
        matches!(ua_platform_family(ua), "android" | "ios") || ua.contains("Mobile")
    }) || ua_ch_platform.is_some_and(|p| matches!(platform_family(p), "android" | "ios"))
        || nav_platform.is_some_and(|p| {
            let p = p.to_ascii_lowercase();
            matches!(platform_family(&p), "android" | "ios")
                || (p.contains("linux") && (p.contains("arm") || p.contains("aarch64")))
        })
}

/// A language tag as a reason may quote it: 1 to 8 ASCII letters, else `?`.
/// The page's languages are whatever a script put in `navigator.languages`.
fn reason_language(tag: &str) -> &str {
    if (1..=8).contains(&tag.len()) && tag.bytes().all(|b| b.is_ascii_alphabetic()) {
        tag
    } else {
        "?"
    }
}

/// Why `consistency.accept_language_missing` points at automation; `merge`
/// drops it when the finding folds into an intercepting proxy.
const ACCEPT_LANGUAGE_MISSING_WHY: &str =
    ": Chromium omits it only when its language list is empty, as in the headless shell";

/// The request's `Accept-Language` against the page's first language, for
/// both scorers. Browsers build the header and `navigator.languages` from one
/// setting, so the first entries' primary subtags agree. Chromium sends the
/// header on every request unless its language list is empty, as the headless
/// shell's is (Chrome 155, with or without a UA override, while its
/// `navigator.languages` says `en-US`); full Chrome, Edge, Brave and stealth
/// send it. Gecko is left out: Firefox's Settings can empty the list (Firefox
/// 153: no header, `navigator.languages` `en-US`). Only absence or `*`
/// counts, never the header's structure (q-values, Brave's farbled q, the
/// kReduceAcceptLanguage trial).
pub(crate) fn accept_language_finding(
    header: Option<&str>,
    absent: bool,
    ua: Option<&str>,
    js_first: Option<&str>,
) -> Option<(u32, String)> {
    let js = crate::locale::primary_subtag(js_first?);
    if js.is_empty() {
        return None;
    }
    let shown = reason_language(&js);
    match header {
        Some(header) if header != js => Some((
            12,
            format!(
                "Accept-Language header ({}) disagrees with the page's first language ({shown})",
                reason_language(header)
            ),
        )),
        None if absent && ua_expects_h3(ua) && chromium_ua(ua) => Some((
            12,
            format!(
                "Accept-Language header missing while the page reports languages ({shown}){ACCEPT_LANGUAGE_MISSING_WHY}"
            ),
        )),
        _ => None,
    }
}

/// The weak WebRTC finding when the TURN endpoint saw the page's UDP leave from
/// an IPv4 connection's own network (`client_findings`); it never confirms a
/// clamped MSS (`confirms_mss_only`).
pub(crate) const WEBRTC_OWN_UDP_REASON: &str = "WebRTC exposed another same-family public address, but our UDP endpoint saw the page's WebRTC traffic leave from the connection's own network (a carrier's internal or pooled address, or another interface; not a split tunnel)";

/// How many of each WebRTC address list `webrtc_split` reads. A page reports a
/// handful of candidates; the lists are client text as long as the body allows
/// (64 KiB on `/me`, 128 KiB on the v21 observation, which takes no page
/// token). Every public address is compared with every reflexive one, and 6000
/// of each take 0.7 s.
pub(crate) const WEBRTC_ADDRESSES_READ: usize = 32;

/// The page's WebRTC addresses against its HTTP connection (a client report).
/// A server-reflexive address that differs from the connection IP is strong
/// split-tunnel evidence (25). Host-only addresses are weaker (8): ordinary
/// dual-stack and multi-homed clients can expose another legitimate address.
/// `merge` and v21 both ask it. Each list counts up to
/// [`WEBRTC_ADDRESSES_READ`] addresses.
pub(crate) fn webrtc_split(
    udp: &UdpEgress,
    public_ips: &[String],
    srflx_candidates: &[String],
) -> Option<(u32, String)> {
    let conn_ip = udp.conn.as_str();
    // Canonicalize IPv4-mapped IPv6 on BOTH sides so a `::ffff:a.b.c.d` leaked
    // candidate is compared as the v4 it really is (not mis-read as a cross-family
    // v6, and correctly recognised as the same address when it equals the conn IP).
    let conn = conn_ip.parse::<IpAddr>().ok().map(canon_ip);
    // The TURN endpoint saw the page's UDP leave from the connection's own
    // address or network: WebRTC takes the HTTP connection's path. Another
    // address the page reports beside that is a carrier's internal or pooled
    // one or another interface's, not a split. It stays weak, even as a
    // reflexive candidate (the endpoint never answers with a mapped address, so
    // one came from elsewhere), and confirms no clamped MSS
    // (`confirms_mss_only`).
    let udp_egress = udp
        .udp
        .as_deref()
        .and_then(|u| u.parse::<IpAddr>().ok())
        .map(canon_ip);
    let udp_own = udp_egress.is_some() && udp_egress_split(udp).is_none();
    // Carrier numbering and NAT pooling are IPv4's. Beside an IPv6
    // connection another /64 is another network, such as the native one beside
    // a VPN exit, so it keeps the tiers below.
    let carrier_space = udp_own && matches!(conn, Some(IpAddr::V4(_)));
    // Parsed once: each public address below looks it up.
    let reflexive: Vec<IpAddr> = srflx_candidates
        .iter()
        .take(WEBRTC_ADDRESSES_READ)
        .filter_map(|candidate| candidate.parse::<IpAddr>().ok().map(canon_ip))
        .collect();
    let mut weak_split = false;
    for pip in public_ips.iter().take(WEBRTC_ADDRESSES_READ) {
        let Some(p) = pip.parse::<IpAddr>().ok().map(canon_ip) else {
            continue; // hostile/malformed client text is not evidence
        };
        let same_addr = conn == Some(p);
        if same_addr || (udp_own && udp_egress == Some(p)) {
            // Same address as the connection, or the UDP egress the TURN
            // endpoint found in its network — not a leak.
            continue;
        }
        let translator = matches!(p, IpAddr::V4(v4) if v4.octets()[..3] == [192, 0, 0]);
        if is_private_or_cgnat(p) || translator {
            // An address inside a NAT is never an egress: a phone's mobile
            // interface numbered from RFC 6598 space, or from 192.0.0.0/24 (a
            // 464XLAT CLAT's 192.0.0.4, a DS-Lite B4's 192.0.0.2), which probes
            // before v76 do not count as private, shown by a browser without
            // mDNS host names.
            continue;
        }
        let same_family = match (conn, Some(p)) {
            (Some(cc), Some(pp)) => cc.is_ipv6() == pp.is_ipv6(),
            _ => false,
        };
        if !same_family {
            // A normal dual-stack client can connect over v4 while exposing its
            // native v6 (or vice versa). Treat this as telemetry, not risk.
            continue;
        }
        if let (Some(IpAddr::V6(cc)), IpAddr::V6(pp)) = (conn, p)
            && cc.segments()[..4] == pp.segments()[..4]
        {
            // IPv6 privacy addresses within the same /64 are the same network,
            // not a VPN split.
            continue;
        }

        let server_reflexive = reflexive.contains(&p);
        if server_reflexive && !carrier_space {
            return Some((
                25,
                format!(
                    "WebRTC server-reflexive IP {pip} ≠ connection IP {conn_ip} (VPN/proxy split)"
                ),
            ));
        }
        weak_split = true;
    }
    weak_split.then(|| {
        let reason = if carrier_space {
            WEBRTC_OWN_UDP_REASON
        } else {
            "WebRTC exposed a different same-family public address (possible multi-homed proxy/VPN split)"
        };
        (8, reason.into())
    })
}

/// The longest text a client's report keeps, in bytes: findings quote and
/// search them, and no real browser's is longer.
const MAX_CLIENT_TEXT: usize = 2048;
/// The longest finding in bytes: some list what the client sent.
const MAX_REASON: usize = 1024;

impl ClientSignals {
    /// A report's body; `None` when it is not one.
    pub(crate) fn read(body: &[u8]) -> Option<Self> {
        fn cut(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::String(text) => {
                    text.truncate(text.floor_char_boundary(MAX_CLIENT_TEXT))
                }
                serde_json::Value::Array(values) => values.iter_mut().for_each(cut),
                serde_json::Value::Object(fields) => fields.values_mut().for_each(cut),
                _ => {}
            }
        }
        let mut value = serde_json::from_slice(body).ok()?;
        cut(&mut value);
        serde_json::from_value(value).ok()
    }
}

/// Score the client-reported signals against the server context. Returns a
/// capped-internally additive delta plus human reasons.
pub(crate) fn client_findings(
    c: &ClientSignals,
    server: &ServerSignals,
) -> Vec<(u32, Vec<String>)> {
    let mut found: Vec<(u32, Vec<String>)> = Vec::new();
    let real_browser = server.expected_h3; // UA claims a mainstream browser

    // ---- JS / automation leaks (strongest class) ----
    if c.js.webdriver {
        found.push((40, vec!["navigator.webdriver = true (automation)".into()]));
    }
    if !c.js.automation_props.is_empty() {
        found.push((
            25,
            vec![format!(
                "Automation driver properties present: {}",
                c.js.automation_props.join(", ")
            )],
        ));
    }
    if c.js.devtools_client {
        // One fact with the clicks it sends, which say more: only a driver's.
        let ua = server.user_agent.as_deref();
        let clicked = devtools_clicks(&c.interaction, ua.unwrap_or(""));
        let points = devtools_client_points(shared_browser(c, ua));
        let points = if clicked { 0 } else { points };
        found.push((points, vec![DEVTOOLS_CLIENT_REASON.into()]));
    }
    if c.js.permission_anomaly {
        found.push((
            10,
            vec!["Notification/permission state inconsistency (headless)".into()],
        ));
    }
    // The HTTP User-Agent is server-observed while navigator.userAgent is
    // client-observed. A mismatch is a useful tampering/impersonation variant;
    // absent client data remains neutral.
    if let (Some(http_ua), Some(js_ua)) = (server.user_agent.as_deref(), c.ua.as_deref())
        && !http_ua.trim().eq(js_ua.trim())
    {
        found.push((18, vec![UA_CONFLICT_REASON.into()]));
    }
    // The UA's OS already contradicted by the request headers or the page's
    // platform: the fonts check below would say it again.
    let mut os_claim_contradicted = server.ua_ch_platform_mismatch;
    // UA-platform spoof: navigator.platform contradicts the UA-CH platform.
    if let (Some(p), Some(uap)) = (&c.js.platform, &c.js.ua_data_platform)
        && !platform_matches(p, uap)
    {
        found.push((
            20,
            vec![format!(
                "Platform spoof: navigator.platform={} vs UA-CH={}",
                shown_platform(p),
                shown_platform(uap)
            )],
        ));
        os_claim_contradicted = true;
    }
    // Cross-check both JS platform views against the server-observed UA. Android
    // commonly reports `Linux arm*`, and iPadOS can report `MacIntel`; those
    // compatibility pairs are explicitly allowed by `platform_compatible`, and
    // ChromeOS's `Linux x86_64` by `nav_platform_compatible`.
    if let Some(http_ua) = server.user_agent.as_deref() {
        let ua_family = ua_platform_family(http_ua);
        let platform_mismatch =
            c.js.platform
                .as_deref()
                .is_some_and(|p| !nav_platform_compatible(platform_family(p), ua_family))
                || c.js
                    .ua_data_platform
                    .as_deref()
                    .is_some_and(|p| !platform_compatible(platform_family(p), ua_family));
        if platform_mismatch {
            found.push((
                15,
                vec!["Browser platform signals conflict with the HTTP User-Agent OS".into()],
            ));
            os_claim_contradicted = true;
        }
    }
    // The page's own client hints (`navigator.userAgentData`). Not when the
    // header hints already contradict the UA (a misshapen GREASE brand does
    // not), when a page script replaced the getter
    // (`consistency.navigator_override` says it), or when
    // navigator.userAgent differs from the header (scored above).
    let http_ua = server.user_agent.as_deref().unwrap_or("");
    if server
        .client_hints
        .as_ref()
        .is_none_or(|(_, r)| r == GREASE_BRAND_REASON)
        && !server.ua_ch_platform_mismatch
        && !(c.contexts.reported
            && c.contexts
                .non_native
                .iter()
                .any(|n| n == "userAgent" || n == "userAgentData"))
        && c.ua.as_deref().is_none_or(|ua| ua.trim() == http_ua.trim())
        && let Some((points, reason)) = crate::web_service::ua_ch_js_issue(
            http_ua,
            &c.uach,
            &c.uach_brands,
            &c.uach_full,
            server.ch_chromium_major,
        )
    {
        found.push((points, vec![reason]));
    }
    let hardware_rule = c.js.reported && c.js.hardware_concurrency == 0 && real_browser;
    // A real browser always exposes a non-empty `navigator.languages`. An empty
    // list (with no single `language` either) is a long-standing headless-Chrome /
    // automation tell. Privacy hardening trims entropy but does not empty it.
    let languages_rule = c.js.reported
        && real_browser
        && c.js.languages.is_empty()
        && c.js.language.as_deref().unwrap_or("").is_empty();
    // A desktop browser with zero plugins and no PDF viewer: the headless
    // shell's surface, but also that of Chrome and Edge set to download PDFs
    // (the setting, or the AlwaysOpenPdfExternally policy) and of Firefox with
    // pdf.js off, while new headless has the viewer (Chrome 155, Firefox 158).
    // So it counts only beside another headless tell the page reports, which
    // the shell always shows (no `window.chrome`, the notification state),
    // never alone. Not beside a software WebGL renderer: a GPU-less VDI draws
    // with SwiftShader under the same managed image that turns the viewer off.
    // Mobile browsers expose neither (Android Chrome), so the rule is
    // desktop-only. Any mobile view counts: the HTTP UA, UA-CH, or an ARM
    // `navigator.platform` (Android's "request desktop site" sends a Linux X11
    // UA but keeps that).
    let mobile = handheld_platform(
        server.user_agent.as_deref(),
        c.js.platform.as_deref(),
        c.js.ua_data_platform.as_deref(),
    );
    let headless_beside = c.js.webdriver
        || !c.js.automation_props.is_empty()
        || c.js.permission_anomaly
        || hardware_rule
        || languages_rule
        || c.js.headless_hints.iter().any(|h| h != "no_plugins");
    let empty_plugins =
        real_browser && !mobile && c.js.plugins == 0 && c.js.pdf_viewer_enabled == Some(false);
    if empty_plugins && headless_beside {
        found.push((
            8,
            vec!["No plugins and no PDF viewer for a desktop browser UA".into()],
        ));
    }
    // Absurd hardware claims.
    if hardware_rule {
        found.push((8, vec!["hardwareConcurrency = 0".into()]));
    }
    if languages_rule {
        found.push((
            8,
            vec!["navigator.languages empty for a browser UA (headless)".into()],
        ));
    }
    // The probe's hint list repeats three facts the rules above already
    // score; such a hint counts only when its own rule did not fire. Its
    // `no_plugins` (no plugins under a desktop Chrome UA, viewer or not) is
    // held to the plugin rule's terms, never alone, but under a handheld
    // view too: an arm64 headless shell's `Linux aarch64` reads as one,
    // while Android in desktop mode shows no other tell. A viewer without
    // its plugins is no setting (Blink derives both from one fact), so that
    // hint still counts alone.
    let hints: Vec<&str> =
        c.js.headless_hints
            .iter()
            .map(String::as_str)
            .filter(|h| match *h {
                "webdriver_flag" => !c.js.webdriver,
                "no_plugins" => {
                    !empty_plugins && (headless_beside || c.js.pdf_viewer_enabled == Some(true))
                }
                "empty_languages" => !languages_rule,
                _ => true,
            })
            .collect();
    if !hints.is_empty() {
        // Several independent headless tells; scale modestly with count.
        let add = (hints.len() as u32 * 8).min(24);
        found.push((add, vec![format!("Headless hints: {}", hints.join(", "))]));
    }

    // ---- Screen geometry sanity ----
    let (scdelta, screasons) = score_screen(&c.screen, real_browser);
    found.push((scdelta, screasons));

    // ---- Touch input and screen values vs the CSS engine ----
    let (mdelta, mreasons) = score_media(c, server);
    found.push((mdelta, mreasons));

    // ---- How the page was actually scrolled and touched ----
    let (idelta, ireasons) = score_interaction(c, server);
    found.push((idelta, ireasons));

    // ---- navigator in the page vs in a worker ----
    let (xdelta, xreasons) = score_contexts(c, server);
    // A worker naming another OS than the header UA already says what the
    // fonts check below would (as `tells_the_header_os_lie` counts it).
    if xreasons
        .first()
        .is_some_and(|r| r.starts_with("Page navigator differs from a worker's"))
        && worker_names_another_os(
            c,
            server
                .user_agent
                .as_deref()
                .map_or("other", ua_platform_family),
        )
    {
        os_claim_contradicted = true;
    }
    found.push((xdelta, xreasons));
    found.push(score_native_patch(c));

    // ---- Accept-Language header vs navigator.languages ----
    if let Some((points, reason)) = accept_language_finding(
        server.accept_language.as_deref(),
        server.accept_language_absent,
        server.user_agent.as_deref(),
        c.js.languages
            .first()
            .or(c.js.language.as_ref())
            .map(String::as_str),
    ) {
        found.push((points, vec![reason]));
    }

    // ---- WebRTC ----
    // Whether WebRTC is enabled/disabled is a *weak* signal (privacy extensions,
    // hardened browsers, policy) — it is treated only as a fingerprint trait, not
    // a risk. Only a genuine IP leak (`webrtc_split`) adds to the score.
    if let Some((points, reason)) = webrtc_split(
        &server.udp_view(),
        &c.webrtc.public_ips,
        &c.webrtc.srflx_candidates,
    ) {
        found.push((points, vec![reason]));
    }

    // ---- Locale: timezone ↔ IP geo ----
    // The timezone follows the device; one in another region than the IP is a
    // proxy/VPN exit elsewhere. The browser language is not scored: it says
    // where a person is from, not where they are (see `locale`).
    let high_geo_rtt = high_geo_rtt_detected(server);
    if let (Some(tz), Some(cc)) = (&c.locale.timezone, &server.geo_cc) {
        let (ldelta, lreason) = crate::locale::score_timezone_vs_ip(tz, cc);
        if ldelta > 0
            && let Some(r) = lreason
        {
            found.push((ldelta, vec![r]));
        }
        if high_geo_rtt && crate::locale::timezone_country_mismatch(tz, cc) {
            found.push((
                crate::geo_rtt::HIGH_RTT_TIMEZONE_BONUS,
                vec![
                "Extreme geo-RTT plus remote browser timezone strongly corroborate a tunnel/VPN"
                    .into(),
            ],
            ));
        }
    }
    // tz offset that contradicts the IANA timezone string is a coarse-spoof tell.
    // Many headless/datacenter browsers default to UTC with a zero offset.
    // Mutually exclusive with the timezone rules above: `region_of_tz("UTC")` is
    // None, so neither they nor the RTT bonus judge a UTC timezone. Pinned by
    // `utc_timezone_is_judged_once`.
    if let Some(tz) = &c.locale.timezone
        && tz == "UTC"
        && c.locale.tz_offset_min == 0
        && real_browser
    {
        found.push((
            6,
            vec![
                "Timezone UTC with zero offset (a server default, also used by privacy browsers)"
                    .into(),
            ],
        ));
    }

    // ---- FROST OPFS / SSD storage-timing ----
    let (sdelta, sreasons) = score_storage(&c.storage, real_browser);
    found.push((sdelta, sreasons));

    // ---- WebGL GPU renderer ----
    let ua = server.user_agent.as_deref().unwrap_or("");
    let mut webgl = c.webgl.clone();
    // Not Brave, which changes these strings itself.
    let worker = c.contexts.worker.as_ref().filter(|_| !c.media.brave);
    let worker = worker.map_or("", |w| &w.webgl_renderer);
    let (drawn, replaced) = drawn_renderer(ua, &c.webgl.renderer, worker);
    if webgl.renderer != drawn {
        webgl.renderer = drawn.to_owned();
        webgl.vendor.clear();
        webgl.patched = false; // the same script
    }
    found.push(score_webgl(&webgl, &c.webgpu, &c.js, ua, real_browser));
    // Apart from what that GPU says about the platform, which may be one
    // finding with the SYN's.
    if replaced {
        found.push((20, vec![GPU_REPLACED_REASON.into()]));
    }

    // ---- The UA's OS against the fonts the page renders ----
    if !os_claim_contradicted && let Some(reason) = os_fonts_conflict(ua, &c.fonts, mobile) {
        found.push((15, vec![reason.into()]));
    }

    // ---- The engine and hardware against the claimed device's ----
    // Chromium's hints under another browser's User-Agent already name the
    // engine; missing ones or another major under a Chrome one do not.
    let hints_name_the_engine = server.client_hints.is_some()
        && crate::stack_fp::ua_family(ua) != Some(crate::stack_fp::Family::Chromium);
    if let Some((points, reason)) = crate::device_ref::finding(c, ua, hints_name_the_engine) {
        found.push((points, vec![reason]));
    }

    // ---- Google Chrome brand on an engine without H.264/AAC ----
    if c.contexts.reported
        && let Some(worker) = &c.contexts.worker
        && chromium_posing_as_chrome(
            server.chrome_brand,
            ua,
            &c.contexts.main.codecs,
            &worker.codecs,
        )
    {
        found.push((15, vec![MEDIA_CODECS_REASON.into()]));
    }

    // Client-reported image completion remains telemetry only. The server-side
    // token/IP-bound honeypot is authoritative; scoring both would count one
    // underlying image failure as two independent modalities.

    for reason in found.iter_mut().flat_map(|(_, reasons)| reasons) {
        reason.truncate(reason.floor_char_boundary(MAX_REASON));
    }
    found
}

/// The client findings summed, capped at 70 as `merge` caps them.
#[cfg(test)]
pub fn score_client(c: &ClientSignals, server: &ServerSignals) -> (u32, Vec<String>) {
    let found = client_findings(c, server);
    let score = found.iter().map(|(p, _)| p).sum::<u32>().min(70);
    (score, found.into_iter().flat_map(|(_, r)| r).collect())
}

/// A phone, by its User-Agent: iPhone/iPod, or Android with the `Mobile` token
/// (Android tablets omit it).
fn phone_ua(ua: &str) -> bool {
    ua.contains("iPhone")
        || ua.contains("iPod")
        || (ua.contains("Android") && ua.contains("Mobile"))
}

/// Handhelds, TVs and consoles, whose browsers may legitimately report no
/// pointing device (remote control, gamepad).
fn handheld_or_tv_ua(ua: &str) -> bool {
    [
        "Android",
        "iPhone",
        "iPad",
        "iPod",
        "Mobile",
        "SmartTV",
        "SMART-TV",
        "Tizen",
        "Web0S",
        "WebOS",
        "CrKey",
        "HbbTV",
        "BRAVIA",
        "VIDAA",
        "AFT",
        "PlayStation",
        "Xbox",
        "Nintendo",
    ]
    .iter()
    .any(|marker| ua.contains(marker))
}

/// The major version after `token` (`Chrome/`, `Firefox/`) in a User-Agent.
fn ua_major(ua: &str, token: &str) -> Option<u32> {
    let rest = &ua[ua.find(token)? + token.len()..];
    rest.split(|ch: char| !ch.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The UA's engine defers off-screen `loading="lazy"` images: Chrome 77+ and
/// Firefox 75+ (80 for both, to cover their Android builds).
fn native_lazy_loading(ua: Option<&str>) -> bool {
    let Some(ua) = ua else { return false };
    ua_major(ua, "Firefox/")
        .or_else(|| ua_major(ua, "Chrome/"))
        .is_some_and(|v| v >= 80)
}

/// The CSS beacons contradict the device the User-Agent claims: a phone UA on
/// a desktop-class input device (no coarse pointer, no phone-sized screen), or
/// a desktop browser with no pointing device at all, which is how headless
/// Chrome evaluates `pointer`. Server-verified: no script can change what the
/// CSS engine fetched.
fn css_device_conflict(server: &ServerSignals) -> Option<String> {
    css_conflicts_with_ua(
        server.user_agent.as_deref()?,
        server.css_pointer.as_deref()?,
        server.css_small_screen?,
    )
}

/// [`css_device_conflict`] of the beacons themselves; v21 asks it too.
pub(crate) fn css_conflicts_with_ua(ua: &str, pointer: &str, small_screen: bool) -> Option<String> {
    if phone_ua(ua) && pointer != "coarse" && !small_screen {
        return Some(format!(
            "Phone User-Agent on a desktop input device: CSS pointer {pointer}, no phone-sized screen (server-verified)"
        ));
    }
    if pointer == "none" && ua_expects_h3(Some(ua)) && !handheld_or_tv_ua(ua) {
        return Some(
            "Desktop browser User-Agent with no pointing input device in CSS (headless; server-verified)"
                .into(),
        );
    }
    None
}

/// A shadow rule: decoy images fetched without the page's CSS evaluated.
pub(crate) const DECOY_NO_POINTER: &str = "decoy_no_pointer";

/// A shadow rule: a connection that fetched the scanner page and then navigated
/// to `/me` with nothing in between, the page's decoys never asked for
/// (`ServerSignals::page_then_me`).
pub(crate) const PAGE_THEN_ME: &str = "page_then_me";

/// Every rule `merge` may put in `MeVerdict::shadow`.
pub(crate) const SHADOW_RULES: &[&str] = &[DECOY_NO_POINTER, PAGE_THEN_ME, PHONE_SPEED];

/// A phone User-Agent on a device faster than any phone lds-capture measured
/// (`device_ref::too_fast_for_a_phone`).
pub(crate) const PHONE_SPEED: &str = "phone_speed";

/// Every CSS engine matches exactly one `pointer` value (Chrome and Firefox
/// long before 80), so a page whose required decoys all arrived, without the
/// trap or a beacon conflict, yet with no pointer beacon at all, had its images
/// fetched by something that did not evaluate its CSS: a client reading the
/// decoy cascade as text, or guessing the trap. `None` when the page is not
/// judged. Server-measured; whether the page says it was hidden is not read:
/// hidden and prerendered Chrome 155 pages and a Firefox 158 background tab
/// request the beacon too. Only the page token's own record shows the beacons:
/// without a token `/me` reads the address's latest page, counts only
/// (`web_service::honeypot_summary`). Shadow only.
fn decoys_without_pointer(
    server: &ServerSignals,
    client: Option<&ClientSignals>,
    enforce_h3: bool,
) -> Option<bool> {
    let judged = enforce_h3
        && client.is_some_and(|c| c.hp_token.as_deref().is_some_and(|t| !t.is_empty()))
        && server.expected_h3
        && native_lazy_loading(server.user_agent.as_deref())
        && server.honeypot_total > 0
        && server.honeypot_loaded == server.honeypot_total
        && !server.honeypot_trap
        && !server.honeypot_css_conflict;
    judged.then(|| server.css_pointer.is_none())
}

/// A phone UA on a device with no touch input at all: no touch points, no
/// touch events, no coarse pointer.
fn phone_without_touch(c: &ClientSignals, ua: &str) -> bool {
    c.media.reported
        && phone_ua(ua)
        && c.js.max_touch_points == 0
        && !c.media.touch_events
        && c.media.pointer != "coarse"
}

/// The input events whose `isTrusted === false` the probe counts.
const UNTRUSTED_TYPES: [&str; 6] = [
    "touchstart",
    "wheel",
    "keydown",
    "pointerdown",
    "mousedown",
    "click",
];

/// Mouse clicks as DevTools sends them, under a desktop Chromium's User-Agent.
fn devtools_clicks(i: &Interaction, ua: &str) -> bool {
    i.reported
        && i.devtools_presses > 0
        && !i.pressure_pointer
        && ua.contains("Chrome/")
        && ["Windows NT", "Macintosh", "CrOS", "X11"]
            .iter()
            .any(|os| ua.contains(os))
        && !["Android", " VR ", "OculusBrowser", "OpenHarmony", "ArkWeb"]
            .iter()
            .any(|t| ua.contains(t))
}

/// What the visitor's input did, from [`Interaction`]:
///   * a touch device (touch points and a phone UA or coarse pointer) scrolled
///     repeatedly with no finger, wheel, key or pointer before it — the page
///     is driven by a script, as automation on an emulated phone does. A
///     single jump is not enough: screen readers and iOS status-bar taps also
///     scroll without page events;
///   * a wheel or a hovering mouse under a phone User-Agent: a desktop wearing
///     a phone UA. Not scored again when the CSS or touch checks said so;
///   * input events a script dispatched (`isTrusted === false`);
///   * mouse presses sent through the DevTools protocol (Blink: pressure 0
///     with the button down, where mice and touchpads report 0.5). Desktop
///     Chromium only: not under Android, whose mice report 1.0, nor under
///     Chromium that feeds input through its own layer (Quest and Pico, whose
///     UAs say X11; HarmonyOS ArkWeb; TVs), whose presses are unmeasured;
///   * the privacy notice dismissed sooner than a person can react, by a
///     pointer that jumped onto its button (any engine: the page decides);
///   * a driver's click marker (nodriver, zendriver, SeleniumBase's CDP mode)
///     drawn on the page (any engine).
fn score_interaction(c: &ClientSignals, server: &ServerSignals) -> (u32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();
    let i = &c.interaction;
    let Some(ua) = server.user_agent.as_deref().filter(|_| i.reported) else {
        return (score, reasons);
    };

    let touch_device = c.js.max_touch_points > 0 && (phone_ua(ua) || c.media.pointer == "coarse");
    let viewport = i.viewport_height.max(1);
    if touch_device
        && (i.scroll_none >= 3 || (i.scroll_none >= 2 && i.scroll_none_px >= 2 * viewport))
    {
        score += 12;
        reasons.push(format!(
            "Scrolled a touch screen without touching it ({} scroll gestures with no input before them, {} px; scripted or emulated)",
            i.scroll_none, i.scroll_none_px
        ));
    }

    if phone_ua(ua)
        && (i.wheel_events > 0 || i.mouse_moves > 0)
        && !phone_without_touch(c, ua)
        && css_device_conflict(server).is_none()
    {
        score += 12;
        reasons.push(format!(
            "Mouse or wheel input device under a phone User-Agent ({} wheel events, {} mouse moves; desktop emulation)",
            i.wheel_events, i.mouse_moves
        ));
    }

    if i.untrusted > 0 {
        score += 10;
        // Client-sent: quote only the types the probe listens to.
        let mut types: Vec<&str> = Vec::new();
        for t in i.untrusted_types.iter().map(String::as_str) {
            if UNTRUSTED_TYPES.contains(&t) && !types.contains(&t) {
                types.push(t);
            }
        }
        reasons.push(format!(
            "Script-dispatched input events (isTrusted=false: {})",
            if types.is_empty() {
                "unknown".to_owned()
            } else {
                types.join(", ")
            }
        ));
    }

    let devtools = devtools_clicks(i, ua);
    if devtools {
        score += 20;
        let n = i.devtools_presses;
        reasons.push(format!(
            "Clicks sent through the DevTools protocol ({n} mouse {} with the button down reported pressure 0; mice and touchpads report 0.5)",
            if n == 1 { "press" } else { "presses" }
        ));
    }

    // Puppeteer's default click on the notice is one press both rules see
    // (pressure 0, a pointer jumping onto the button): it counts once, at the
    // DevTools tell's 20, with both reasons listed.
    if i.fast_consent > 0 {
        if !devtools {
            score += 10;
        }
        reasons.push(
            "Dismissed the privacy notice faster than a person can react (a pointer jumped onto \
             the button and pressed it within 150 ms of the notice appearing; scripted click)"
                .to_owned(),
        );
    }

    // Chromium only: WebKit's evaluateJavaScript always carries a user
    // gesture, so every iOS browser and in-app browser would match. Android
    // WebView is out too: an app's loadUrl("javascript:...") runs through
    // Blink's LoadJavaScriptURL, which activates the page like a bookmarklet.
    if i.activation_no_input
        && crate::stack_fp::ua_family(ua) == Some(crate::stack_fp::Family::Chromium)
        && !ua.contains("; wv)")
    {
        score += 15;
        reasons.push(
            "User activation without input: the page was marked as used while no key, pointer, \
             touch or focus event reached it (script evaluated with a user gesture, as Puppeteer \
             and Playwright do)"
                .to_owned(),
        );
    }

    // The driver's own artifact, as its properties are (`automation_props`): no
    // browser, extension or assistive tool draws it, so no UA gate. Alone it
    // stays at 25, clean, as ChromeDriver's globals do.
    if i.driver_marker {
        score += 25;
        reasons.push(DRIVER_MARKER_REASON.to_owned());
    }
    (score, reasons)
}

/// A developer with DevTools open gives it too, so alone it stays clean.
pub(crate) const DEVTOOLS_CLIENT_REASON: &str =
    "DevTools client attached to the page (an automation driver, or an open DevTools window)";

const DRIVER_MARKER_REASON: &str = "Click marker of a browser-automation driver on the page \
     (nodriver, zendriver and SeleniumBase's CDP mode draw a red dot, animation \
     show-pointer-ani, on elements they click)";

/// navigator.platform overridden in the page, as its worker shows. An iPad
/// asking for desktop sites (the default) says MacIntel in the page and iPad in
/// its workers.
pub(crate) fn worker_platform_differs(
    ua: Option<&str>,
    touch_points: i32,
    page: &str,
    worker: &str,
) -> bool {
    let ipad = page == "MacIntel"
        && worker == "iPad"
        && touch_points > 1
        && ua.and_then(crate::stack_fp::ua_family) == Some(crate::stack_fp::Family::WebKit);
    !page.is_empty() && !worker.is_empty() && page != worker && !ipad
}

/// What Chromium calls itself in a shared worker (`own`), where that is not
/// the device the request's User-Agent names: `HeadlessChrome`, or another OS.
/// An override set for a page (a driver's, DevTools' device mode) reaches its
/// dedicated workers too, but not a shared one.
pub(crate) fn overridden_browser(ua: &str, own: &str) -> Option<&'static str> {
    if !ua.contains("Chrome/") || !own.contains("Chrome/") {
        return None;
    }
    if own.contains("HeadlessChrome/") && !ua.contains("HeadlessChrome/") {
        return Some("HeadlessChrome");
    }
    overridden_os(platform_family(ua), own)
}

/// The OS Chromium names in a shared worker, where the User-Agent's is another.
/// Android's desktop mode is no lie: the browser itself then sends a desktop's
/// User-Agent (Chrome a Linux one, Edge a Windows one). Nor is a headset's
/// mobile mode (untested): its own User-Agent is a desktop Linux's.
pub(crate) fn overridden_os(claimed: &str, own: &str) -> Option<&'static str> {
    let real = platform_family(own);
    if own.contains(" VR ") {
        return None;
    }
    (claimed != real && claimed != "other" && !["other", "android"].contains(&real)).then_some(real)
}

/// Points of an attached DevTools client: none beside the device it names in
/// the browser's place (DevTools' device mode, one session). A developer's
/// window has no headless browser to hide.
pub(crate) fn devtools_client_points(browser: Option<&str>) -> u32 {
    if browser.is_none_or(|b| b == "HeadlessChrome") {
        20
    } else {
        0
    }
}

/// Points of the navigator override: more when the browser itself names
/// another device ([`overridden_browser`]). One lie, so one finding.
pub(crate) fn navigator_override_points(browser: Option<&str>) -> u32 {
    if browser.is_some() { 45 } else { 20 }
}

pub(crate) fn navigator_override_reason(differs: &str) -> String {
    format!("Page navigator differs from a worker's (overridden in the page): {differs}")
}

/// [`overridden_browser`] of this visit.
fn shared_browser(c: &ClientSignals, ua: Option<&str>) -> Option<&'static str> {
    let shared = c.contexts.shared.as_ref().filter(|_| c.contexts.reported)?;
    overridden_browser(ua?, &shared.ua)
}

/// `navigator` overridden in the page: the values differ from a dedicated
/// worker's (UA, platform, first language, timezone; core count only for
/// Chromium without Brave, which farbles it), or its getters are not native
/// code. One finding: both are the same override seen two ways.
fn score_contexts(c: &ClientSignals, server: &ServerSignals) -> (u32, Vec<String>) {
    let x = &c.contexts;
    if !x.reported {
        return (0, Vec::new());
    }
    let mut differs = Vec::new();
    if let Some(w) = &x.worker {
        let m = &x.main;
        let mut compare = |field: &str, page: String, worker: String| {
            if !page.is_empty() && !worker.is_empty() && page != worker {
                differs.push(format!("{field} {page} vs {worker}"));
            }
        };
        compare("UA", m.ua.clone(), w.ua.clone());
        let ua = server.user_agent.as_deref();
        if worker_platform_differs(ua, c.js.max_touch_points, &m.platform, &w.platform) {
            compare("platform", m.platform.clone(), w.platform.clone());
        }
        compare(
            "language",
            m.languages.first().cloned().unwrap_or_default(),
            w.languages.first().cloned().unwrap_or_default(),
        );
        compare("timezone", m.timezone.clone(), w.timezone.clone());
        let chromium = server
            .user_agent
            .as_deref()
            .is_some_and(|ua| ua.contains("Chrome/"));
        if chromium && !c.media.brave && m.hardware_concurrency > 0 && w.hardware_concurrency > 0 {
            compare(
                "cores",
                m.hardware_concurrency.to_string(),
                w.hardware_concurrency.to_string(),
            );
        }
    }
    let browser = shared_browser(c, server.user_agent.as_deref());
    if let Some(browser) = browser {
        differs.push(format!("the browser itself is {browser}"));
    }
    if !differs.is_empty() {
        (
            navigator_override_points(browser),
            vec![navigator_override_reason(&differs.join("; "))],
        )
    } else if !x.non_native.is_empty() {
        (
            15,
            vec![format!(
                "Native getters replaced or imitated by script (navigator, window.chrome, input events): {}",
                x.non_native.join(", ")
            )],
        )
    } else {
        (0, Vec::new())
    }
}

/// `Function.prototype.toString` wrapped in the page. Stealth plugins
/// (puppeteer-extra, its Playwright ports) wrap it in a Proxy so the functions
/// they replace read as `[native code]`; the wrapper answers an invalid
/// receiver with its own error ("Cannot read properties of null"), while the
/// engine, still visible in a worker the init scripts never reach, says
/// "requires that 'this' be a Function". Same engine on both sides, so no
/// per-browser message list.
fn score_native_patch(c: &ClientSignals) -> (u32, Vec<String>) {
    let x = &c.contexts;
    let Some(worker) = x.worker.as_ref().filter(|_| x.reported) else {
        return (0, Vec::new());
    };
    let (page, engine) = (&x.main.to_string_error, &worker.to_string_error);
    if page.is_empty() || engine.is_empty() || page == engine {
        return (0, Vec::new());
    }
    (
        20,
        vec![format!(
            "Function.prototype.toString is wrapped in the page, not in a worker: a stealth script hiding the functions it replaced (page \"{}\", engine \"{}\")",
            shown_message(page),
            shown_message(engine)
        )],
    )
}

/// A client-reported error message in a finding: one line, at most 80 chars.
fn shown_message(message: &str) -> String {
    message
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect()
}

/// Touch and screen claims checked against the CSS engine (`matchMedia`):
///   * a phone User-Agent with no touch input at all (no touch points, no touch
///     events, no coarse pointer) is a desktop browser wearing a phone UA. Not
///     scored again when the server-verified beacons already said so;
///   * `screen.width/height` or `devicePixelRatio` outside the CSS
///     `device-width/height` / `resolution` the same engine reports means those
///     properties were redefined from JS. Chromium only: Firefox
///     (resistFingerprinting) and Safari (fingerprinting protection) may spoof
///     screen values themselves, and Brave and Samsung Internet farble them.
fn score_media(c: &ClientSignals, server: &ServerSignals) -> (u32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();
    let m = &c.media;
    let Some(ua) = server.user_agent.as_deref().filter(|_| m.reported) else {
        return (score, reasons);
    };

    if phone_without_touch(c, ua) && css_device_conflict(server).is_none() {
        score += 12;
        reasons.push(
            "Phone User-Agent but no touch input device (maxTouchPoints 0, no touch events, no coarse pointer)"
                .into(),
        );
    }

    if ua.contains("Chrome/") && !ua.contains("SamsungBrowser") && !m.brave {
        let off = |js: i32, css: i32| js > 0 && css > 0 && (js - css).abs() > 2;
        let mut overridden = Vec::new();
        if off(c.screen.width, m.device_width) || off(c.screen.height, m.device_height) {
            overridden.push(format!(
                "screen {}x{} vs CSS device {}x{}",
                c.screen.width, c.screen.height, m.device_width, m.device_height
            ));
        }
        if m.dpr_match == Some(false) && c.screen.device_pixel_ratio > 0.0 {
            overridden.push(format!(
                "devicePixelRatio {} outside CSS resolution",
                c.screen.device_pixel_ratio
            ));
        }
        if !overridden.is_empty() {
            score += 12;
            reasons.push(format!(
                "Values overridden in JS disagree with CSS media queries: {}",
                overridden.join("; ")
            ));
        }
    }
    (score, reasons)
}

/// Screen-geometry sanity. Real browsers report internally-consistent screen
/// metrics; headless engines and hand-rolled clients frequently fabricate them
/// (0×0 viewports, an available area larger than the physical screen, a
/// device-pixel-ratio of 0). Each check is chosen to have a near-zero false
/// positive rate on genuine browsers and only runs when the probe actually
/// reported screen data and the UA claims a mainstream browser.
fn score_screen(s: &Screen, real_browser: bool) -> (u32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();

    // Only meaningful if the client reported any screen data at all.
    let reported = s.width > 0 || s.height > 0 || s.inner_width > 0 || s.inner_height > 0;
    if !real_browser || !reported {
        return (score, reasons);
    }

    // A rendered browser must have a positive physical screen size.
    if s.width <= 0 || s.height <= 0 {
        score += 10;
        reasons.push("Screen dimensions are zero/invalid for a browser".into());
    } else {
        // The usable (avail*) area can never exceed the physical screen on a real
        // browser; the OS chrome only shrinks it. Exceeding it means fabrication.
        // (Note: window.innerWidth CAN exceed screen.width under zoom-out, so that
        // is deliberately NOT checked.)
        if s.avail_width > s.width || s.avail_height > s.height {
            score += 8;
            reasons.push("Available screen area exceeds physical screen (fabricated)".into());
        }
    }

    // Every real display reports a positive devicePixelRatio (1.0, 1.25, 2.0, …).
    if s.device_pixel_ratio <= 0.0 {
        score += 6;
        reasons.push("devicePixelRatio = 0 for a browser UA".into());
    }

    (score, reasons)
}

/// Points for WebGL drawn by Windows' WARP adapter ("Microsoft Basic Render
/// Driver"). Chromium 144+ falls back to it (not to SwiftShader) when Windows
/// has no usable GPU: a VM, VDI or remote desktop, a blocklisted driver,
/// hardware acceleration switched off; Firefox reports it there too. A driven
/// browser on a GPU-less Windows VM does the same, new headless included, so it
/// is a soft signal that counts only beside other evidence: alone it stays
/// clean.
const WARP_POINTS: u32 = 8;
const WARP_REASON: &str = "Windows software WebGL (WARP): no usable GPU, as in a VM, VDI or remote desktop, or with hardware acceleration off";

/// WebGL GPU-renderer scoring. Four angles, all high-signal / low-false-positive:
///   * a **software rasterizer** (SwiftShader / llvmpipe / Mesa OffScreen) for
///     a desktop-browser UA → headless / no-GPU / datacenter VM (real Chrome on
///     a real machine uses the hardware GPU); Windows' WARP adapter is a soft
///     signal of its own (`WARP_POINTS`);
///   * a GPU or graphics backend that **contradicts the claimed platform** (an
///     Apple GPU on Windows, Direct3D off Windows, Metal off Apple, a phone
///     GPU on a Mac) → spoofed UA;
///   * GL **limits below what the claimed backend guarantees** → a renderer
///     string replaced over a software or virtual GPU;
///   * a WebGPU adapter on the **other side of the Apple hardware boundary**
///     from the WebGL GPU (Chromium) → one of the two strings is spoofed.
///
/// Only runs for a mainstream-browser UA and when the probe reported a renderer.
/// The WebGL renderer to judge, and whether the page replaced it: a script in
/// the page cannot rewrite a dedicated worker's answer. Chromium only.
pub(crate) fn drawn_renderer<'a>(ua: &str, page: &'a str, worker: &'a str) -> (&'a str, bool) {
    if page.is_empty() || worker.is_empty() || !ua.contains("Chrome/") {
        return (page, false);
    }
    // Chromium's RENDERER, all a page is left with where a privacy extension
    // withholds the debug extension: it hides a GPU, but names no other.
    (worker, page != worker && page != "WebKit WebGL")
}

pub(crate) const GPU_REPLACED_REASON: &str =
    "WebGL renderer replaced in the page: a worker draws on another GPU";

fn score_webgl(
    g: &WebGl,
    gpu: &WebGpu,
    js: &JsLeaks,
    ua: &str,
    real_browser: bool,
) -> (u32, Vec<String>) {
    let mut score = 0;
    let mut reasons = Vec::new();
    // null in stock Chromium and WebKit until the extension is asked for: a
    // script answers for WebGL, to spoof it or for privacy. What it put there
    // is found below, so it counts only without those findings.
    // shortcut: Firefox is not judged, as its WebGL answers are untested.
    use crate::stack_fp::Family;
    let family = crate::stack_fp::ua_family(ua);
    let chromium = family == Some(Family::Chromium);
    let by_script = g.patched && (chromium || family == Some(Family::WebKit));
    const BY_SCRIPT: &str = "WebGL renderer answered by a script, not by the browser";
    let renderer = g.renderer.to_ascii_lowercase();
    let vendor = g.vendor.to_ascii_lowercase();
    // GPU vendor vs claimed OS platform (navigator.platform / UA-CH platform).
    let plat = js
        .platform
        .as_deref()
        .or(js.ua_data_platform.as_deref())
        .unwrap_or("");
    let os = platform_family(plat);
    let platform_conflict = gpu_platform_conflict(&renderer, &vendor, os).map(|why| {
        format!(
            "WebGL GPU '{}' contradicts claimed platform '{plat}' ({why}; spoofed UA)",
            g.renderer
        )
    });
    if !real_browser {
        // Safari too: the rest is known for Chromium and Firefox only.
        let found = platform_conflict.or(by_script.then(|| BY_SCRIPT.into()));
        return found.map_or((0, reasons), |reason| (15, vec![reason]));
    }

    // Software / non-hardware renderers. Headless Chromium draws with
    // SwiftShader (forced by the headless shell everywhere, by new headless on
    // Linux). So do some people on a GPU-less Windows: Chrome 143 and older,
    // and newer ones under the EnableUnsafeSwiftShader policy; they keep the
    // 25, 45 behind TLS inspection.
    const RASTERIZERS: &[&str] = &["swiftshader", "llvmpipe", "softpipe", "mesa offscreen"];
    let rasterizer = RASTERIZERS.iter().any(|s| renderer.contains(s));
    // Windows' WARP adapter, only as ANGLE's Direct3D backend names it under
    // a platform that can be Windows, or as Mesa's d3d12 driver names it for
    // a Linux browser under WSLg ("D3D12 (Microsoft Basic Render Driver)").
    // A bare "Basic Render" is no Chromium or Firefox string, and under
    // another OS's UA the platform finding names the lie, so both keep the
    // rasterizer weight.
    let basic_render = renderer.contains("basic render");
    let warp_api = renderer.contains("direct3d")
        || (os == "linux" && renderer.contains("d3d12 (microsoft basic render"));
    let warp = basic_render && !rasterizer && warp_api && platform_conflict.is_none();
    let software = rasterizer || basic_render;
    if warp {
        score += WARP_POINTS;
        reasons.push(format!("{WARP_REASON}: {}", g.renderer));
    } else if software {
        score += 25;
        reasons.push(format!(
            "Software WebGL renderer (headless/no-GPU): {}",
            g.renderer
        ));
    } else if g.reported && g.renderer.is_empty() && g.vendor.is_empty() {
        // A modern desktop browser exposes a renderer; total absence is unusual
        // (privacy hardening or a stripped/headless engine). Weak signal.
        score += 6;
        reasons.push("WebGL renderer unavailable for a desktop browser UA".into());
    }

    let mut other_gpu = 0;
    if let Some(reason) = &platform_conflict {
        score += 15;
        reasons.push(reason.clone());
    } else if !software
        && chromium
        && gpu.reported
        && gpu.adapter
        && gpu_api_conflict(
            &renderer,
            &vendor,
            &gpu.vendor.to_ascii_lowercase(),
            gpu.fallback,
        )
    {
        // Not beside the platform finding: one spoofed GPU is one finding.
        other_gpu = 15;
        score += other_gpu;
        reasons.push(GPU_API_REASON.into());
    }

    // Limits vs the backend the renderer string names. Chromium only: it is the
    // engine whose ANGLE renderer strings name the backend, and SwiftShader's
    // limits under it are known (8192|16384|8192|8192x8192|…). WARP too: ANGLE
    // sizes Direct3D 11 textures by feature level, in software as on a GPU, so
    // SwiftShader's limits under WARP's string are a replaced renderer chasing
    // WARP's lower weight.
    if (!software || warp)
        && chromium
        && let Some((backend, floor)) = guaranteed_texture_size(&renderer)
    {
        // params: MAX_TEXTURE_SIZE | MAX_CUBE_MAP_TEXTURE_SIZE | MAX_RENDERBUFFER_SIZE | …
        let mut limits = g.params.split('|').map(|v| v.parse::<u32>().ok());
        let max_texture = limits.next().flatten();
        let max_renderbuffer = limits.nth(1).flatten();
        if let (Some(tex), Some(rb)) = (max_texture, max_renderbuffer)
            && tex > 0
            && tex < floor
            && rb < floor
        {
            score += 20;
            reasons.push(format!(
                "WebGL limits contradict the claimed GPU: MAX_TEXTURE_SIZE {tex} is below the {floor} every {backend} GPU supports (renderer string replaced over a software or virtual GPU)"
            ));
            return (score, reasons);
        }
    }
    // The same lie by the shader language: ANGLE names its backend in the
    // renderer string and translates every shader for it.
    if platform_conflict.is_none()
        && chromium
        && let Some((backend, language)) = shader_language(&renderer)
        && ["hlsl", "msl", "spirv", "glsl"].contains(&g.shader.as_str())
        && g.shader != language
    {
        // The other API's GPU above is the same replaced renderer.
        score += 20 - other_gpu;
        reasons.push(format!(
            "WebGL shaders are not the claimed GPU's: the renderer names {backend}, the browser translates for another graphics API ({}; renderer string replaced)",
            g.shader
        ));
    }
    if by_script && score < 15 {
        score = 15;
        reasons.push(BY_SCRIPT.into());
    }

    (score, reasons)
}

/// Why a WebGL renderer cannot run on the claimed platform family, if it
/// cannot. Only hard platform boundaries count: Adreno on Windows (Snapdragon
/// laptops), Mali on Linux or ChromeOS and NVIDIA on Android (Tegra) are real.
pub(crate) fn gpu_platform_conflict(
    renderer: &str,
    vendor: &str,
    plat: &str,
) -> Option<&'static str> {
    let has = |needle: &str| renderer.contains(needle) || vendor.contains(needle);
    let apple_platform = matches!(plat, "mac" | "ios");
    let non_apple = matches!(plat, "win" | "android" | "linux" | "chromeos");
    if has("apple") && non_apple && !(plat == "linux" && has("asahi")) {
        // Asahi Linux runs on Apple silicon and reports the Apple GPU.
        return Some("Apple GPUs only ship in Apple devices");
    }
    // Not "d3d12": Mesa's d3d12 driver runs Linux browsers under WSLg.
    if (renderer.contains("direct3d") || renderer.contains("d3d11") || renderer.contains("d3d9"))
        && plat != "win"
        && plat != "other"
    {
        return Some("Direct3D exists only on Windows");
    }
    if (renderer.contains("metal renderer") || renderer.contains("opengl engine")) && non_apple {
        return Some("a macOS graphics driver");
    }
    if apple_platform && (has("adreno") || has("mali") || has("powervr")) {
        return Some("a phone GPU no Apple device uses");
    }
    if plat == "ios"
        && ["nvidia", "geforce", "radeon", "amd", "intel"]
            .iter()
            .any(|v| has(v))
    {
        return Some("iPhones only have Apple GPUs");
    }
    None
}

/// Which side of the Apple hardware boundary a GPU is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GpuMaker {
    Apple,
    Other,
}

/// The maker a WebGL renderer/vendor pair (lowercased) names, when it names
/// real hardware plainly. None for software and virtual GPUs, anonymised
/// strings (WebKit's "Apple GPU" mask, Firefox's "Mozilla") and a string
/// naming both sides.
fn webgl_maker(renderer: &str, vendor: &str) -> Option<GpuMaker> {
    const NOT_HARDWARE: &[&str] = &[
        "swiftshader",
        "llvmpipe",
        "softpipe",
        "software", // also "Apple Software Renderer"
        "basic render",
        "mesa offscreen",
        "mozilla",
        "vmware",
        "virtualbox",
        "parallels",
        "virgl",
        "virtio",
    ];
    const OTHER: &[&str] = &[
        "nvidia",
        "geforce",
        "quadro",
        "radeon",
        "amd",
        "intel",
        "adreno",
        "qualcomm",
        "mali",
        "powervr",
        "imagination",
        "xclipse",
    ];
    let has = |w: &str| renderer.contains(w) || vendor.contains(w);
    if renderer.is_empty() || renderer == "apple gpu" || NOT_HARDWARE.iter().any(|w| has(w)) {
        return None;
    }
    match (has("apple"), OTHER.iter().any(|w| has(w))) {
        (true, false) => Some(GpuMaker::Apple),
        (false, true) => Some(GpuMaker::Other),
        _ => None,
    }
}

/// The maker a WebGPU `adapter.info.vendor` names. Dawn's hardware vendor
/// names only: `google` (SwiftShader), `microsoft` (WARP), `mesa`, unnamed
/// hex ids and Brave's empty string name none.
fn webgpu_maker(vendor: &str) -> Option<GpuMaker> {
    match vendor {
        "apple" => Some(GpuMaker::Apple),
        "nvidia" | "amd" | "intel" | "qualcomm" | "arm" | "img-tec" | "samsung" | "broadcom"
        | "huawei" => Some(GpuMaker::Other),
        _ => None,
    }
}

pub(crate) const GPU_API_REASON: &str = "WebGPU and WebGL name GPUs on opposite sides of the Apple hardware boundary (one of the two is spoofed)";

/// WebGL and WebGPU name GPUs on opposite sides of the Apple boundary.
/// Chromium only, which the caller checks: there ANGLE and Dawn both read the
/// GPU's PCI vendor, and an Apple-silicon Mac has one GPU. Safari masks WebGL
/// as "Apple GPU" on every Mac while its WebGPU vendor is the Metal device's
/// first word ("amd" on an Intel Mac). No other pair is compared: hybrid
/// laptops give WebGL one vendor and a low-power adapter another.
pub(crate) fn gpu_api_conflict(
    gl_renderer: &str,
    gl_vendor: &str,
    gpu_vendor: &str,
    fallback: bool,
) -> bool {
    if fallback {
        return false;
    }
    match (
        webgl_maker(gl_renderer, gl_vendor),
        webgpu_maker(gpu_vendor),
    ) {
        (Some(gl), Some(gpu)) => gl != gpu,
        _ => false,
    }
}

/// The smallest MAX_TEXTURE_SIZE a graphics backend named in an ANGLE renderer
/// string guarantees: Direct3D 11 feature level 11 (`vs_5_0`) requires 16384,
/// and every Metal GPU current Chrome runs on supports 16384. A macOS OpenGL
/// renderer ("... OpenGL Engine") promises nothing: pre-Metal Macs (HD 3000,
/// GeForce 9400M/320M) report 8192, bare under pre-ANGLE Chrome.
fn guaranteed_texture_size(renderer: &str) -> Option<(&'static str, u32)> {
    if renderer.contains("vs_5_0") {
        Some(("Direct3D 11", 16_384))
    } else if renderer.contains("metal renderer") {
        Some(("Metal", 16_384))
    } else {
        None
    }
}

/// The graphics API an ANGLE renderer string (lowercased) names and the
/// language ANGLE writes its shaders in. SPIR-V, HLSL and MSL each belong to
/// one API; OpenGL and OpenGL ES both take GLSL.
fn shader_language(renderer: &str) -> Option<(&'static str, &'static str)> {
    if !renderer.starts_with("angle (") {
        None
    } else if renderer.contains("direct3d") {
        Some(("Direct3D", "hlsl"))
    } else if renderer.contains("metal renderer") {
        Some(("Metal", "msl"))
    } else if renderer.contains("vulkan") {
        Some(("Vulkan", "spirv"))
    } else if renderer.contains("opengl") {
        Some(("OpenGL", "glsl"))
    } else {
        None
    }
}

/// FROST storage scoring: the capability check only. The read timings are
/// shown, never scored: the page has only the async OPFS path (the sync handle
/// is worker-only), each read is timed by `performance.now()`, which browsers
/// clamp to 0.1 ms or coarser without cross-origin isolation (this site sends
/// no COOP/COEP), and the just-written file sits in the page cache, so a RAM
/// disk and an SSD both read in 0.4-1.3 ms.
fn score_storage(f: &Frost, real_browser: bool) -> (u32, Vec<String>) {
    // OPFS has shipped in every major desktop browser since 2023. A current
    // Chrome/Firefox UA without it suggests an old/stripped/headless engine.
    if real_browser && !f.opfs && matches!(f.error.as_deref(), Some("no_opfs")) {
        return (10, vec!["OPFS unavailable for a modern browser UA".into()]);
    }
    (0, Vec::new())
}

/// Merge server + (optional) client signals into the final verdict.
///
/// `enforce_h3` activates the "real browser must use HTTP/3" penalty; pass
/// `true` only for the `/me` endpoint, `false` for the home-page render.
/// Which question a finding answers. `Automation`: is a script or a spoofed
/// browser on the other end (bot, headless, forged UA/OS/platform, decoys
/// fetched without rendering). `Anonymity`: is the connection hiding where it
/// comes from (VPN, proxy, relay, datacenter, DNS leak, latency of a detour).
/// Only automation decides the verdict; anonymity is reported beside it and
/// raises only the sensitive-site contexts. A VPN is not a bot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    Automation,
    Anonymity,
    None,
}

/// Anonymity findings that share one cause count once: the strongest finding
/// of the group, capped. A tunnel shows up as a VPN-like SYN, a reduced MTU, a
/// datacenter ASN, a nearby exit, a foreign DNS resolver and forwarding
/// headers at the same time; that is one fact, not six.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    Tunnel,
    Rtt,
    Locale,
}

impl Group {
    fn index(self) -> usize {
        self as usize
    }

    fn cap(self) -> u32 {
        match self {
            Group::Tunnel => 45,
            Group::Rtt => 40,
            Group::Locale => 20,
        }
    }
}

pub(crate) fn group_of(code: &str) -> Option<Group> {
    match code {
        "network.vpn_proxy"
        | "network.mtu"
        | "protocol.http3"
        | "network.datacenter"
        | "network.hop_count"
        | "network.dns"
        | "network.proxy_header"
        | "network.webrtc_split"
        | "network.udp_egress"
        | "network.ipv6_leak"
        | "network.rdns"
        | "network.interception"
        | "network.tcp_relay"
        | "network.no_asn" => Some(Group::Tunnel),
        "network.geo_rtt"
        | "network.app_rtt"
        | "network.relay_leg"
        | "network.geo_rtt_timezone" => Some(Group::Rtt),
        "consistency.locale" => Some(Group::Locale),
        _ => None,
    }
}

/// A finding that corroborates a clamped MSS as a VPN rather than a carrier
/// path. A clamped MSS alone is also what mobile cores (GTP), DS-Lite and other
/// carrier encapsulation produce: a 5G phone at home shows MTU 1440 with
/// nothing else. Only evidence a carrier does not produce counts: a hosting
/// exit, proxy headers, a DNS or UDP leak, interception (`merge` takes it only
/// with the interceptor's own SYN), a nearby exit, an address with no ASN
/// record (weak: added only beside the clamp). Not RTT: a roaming SIM is routed
/// home through the same kind of tunnel, so a phone abroad shows MSS 1380
/// and a detour RTT. "No QUIC" says nothing about encapsulation, and the VPN
/// label is the same MSS. Nor a TCP relay: satellite, in-flight and mobile
/// carriers terminate TCP in PEPs.
pub(crate) fn corroborates_reduced_mtu(code: &str) -> bool {
    group_of(code) == Some(Group::Tunnel)
        && !matches!(
            code,
            "network.mtu"
                | "network.vpn_proxy"
                | "protocol.http3"
                | "network.tcp_relay"
                | "network.ipv6_leak"
        )
}

/// SYN labels whose VPN claim rests on the MSS, not on any independent
/// observation.
pub(crate) fn mss_only_vpn_label(label: &str) -> bool {
    label.ends_with("_VPN")
}

/// IPv4 MSS values of VPN apps' default tunnels that no known carrier path
/// sends, so the value itself confirms a `UNIX_VPN` label: 1240, the WireGuard
/// Android app's MTU 1280, and 1265, a multihop WireGuard tunnel on a Linux
/// desktop. Known carrier clamps are 1344-1460; p0f's MTU table has 1280 only
/// as a gif tunnel; PPPoE (1452), DS-Lite and MAP-E (1420, 1412 over PPPoE) and
/// AOSP's APN MTUs (1410-1500) give neither; Android's CLAT sends the IPv6 path
/// MTU minus 68 (1212 at its floor of 1280), so 1240 needs a 1308-byte IPv6
/// path. Exact values only: desktop WireGuard's 1340 is 4 bytes from one LTE
/// carrier's clamp (1344), and Apple's IKEv2 1280 is also a carrier's. Not over
/// IPv6, where the same tunnel sends 20 less and 1220 is the IPv6 minimum
/// MTU's. `capture_stats` counts verdicts per value and SYN family (`mss_me=`),
/// to check this set.
pub(crate) const VPN_ONLY_MSS_V4: [u16; 2] = [1240, 1265];

/// A `UNIX_VPN` label whose exact IPv4 MSS is one of [`VPN_ONLY_MSS_V4`]. Not
/// `DARWIN_VPN` or `WINDOWS_VPN`: no VPN of theirs is known at these values,
/// while iPhones send 1240 for an unknown reason (442 of 2,917 iOS SYNs in the
/// zardaxt set: iOS's CLAT, a carrier's 1280 MTU or a VPN).
pub(crate) fn vpn_only_mss(
    final_label: &str,
    mss: Option<u16>,
    mss_exact: bool,
    ip: IpAddr,
) -> bool {
    final_label == "UNIX_VPN"
        && mss_exact
        && canon_ip(ip).is_ipv4()
        && mss.is_some_and(|m| VPN_ONLY_MSS_V4.contains(&m))
}

/// The country a phone or tablet under a carrier's clamped MSS is probably
/// roaming in: its clock's, when that is not the address's and this visit's
/// own round trips are both slower than the address's country gives and long
/// enough to have come from there through it. `merge` asks only while nothing
/// confirmed the clamp as a VPN. Without the slow path a phone at home with a
/// foreign clock would pass: mobile latency alone reaches a neighbour.
fn roaming_in(s: &ServerSignals, c: &ClientSignals) -> Option<&'static str> {
    let ua = s.user_agent.as_deref()?;
    // A Mac has no touchscreen: that is an iPad's desktop User-Agent.
    let handheld = ["Android", "iPhone", "iPod", "iPad", "Macintosh"]
        .iter()
        .any(|name| ua.contains(name))
        && c.js.max_touch_points > 0
        && c.media.pointer == "coarse";
    let own_stack = s.final_label.starts_with("UNIX_") || s.final_label.starts_with("DARWIN_");
    let visited = crate::rtt_budget::country_of_zone(c.locale.timezone.as_deref()?)?;
    (handheld
        && own_stack
        && s.geo_cc.as_deref()? != visited
        && high_geo_rtt_detected(s)
        && !s.rtt_budget.as_ref()?.out_of_reach.contains(&visited))
    .then_some(visited)
}

/// Points of a tunnel finding that rested on the MSS, once confirmed. A
/// `UNIX_VPN` label starts below the other systems' 45, as carriers clamp
/// Android phones too; a hosting exit settles that. Weaker evidence does not:
/// a roaming phone with a private DNS has a foreign resolver and no VPN.
pub(crate) fn confirmed_vpn_points(final_label: &str, points: u32, datacenter: bool) -> u32 {
    if final_label == "UNIX_VPN" && datacenter {
        45
    } else {
        points
    }
}

/// A public address with no record in the ASN database (`AsnDb::unlisted`):
/// weak tunnel evidence, so both scorers add it only beside a clamped MSS,
/// which it then confirms.
pub(crate) const NO_ASN_REASON: &str = "Address with no record in the ASN database (unannounced or newly leased space, as some VPN exits use), beside a clamped MSS";
pub(crate) const NO_ASN_POINTS: u32 = 5;

/// A SYN that is not the UA's OS stack (`web_service::verdict_inputs`):
/// another OS's, or a sparse shape no browser OS sends. Either the client's
/// own stack or an intercepting proxy's.
pub(crate) fn foreign_syn_label(final_label: &str) -> bool {
    matches!(final_label, "OS_MISMATCH" | "SPARSE_SYN")
}

/// Whether a finding confirms the tunnel findings that rest on a clamped MSS
/// alone (a `*_VPN` label, the reduced MTU): evidence a carrier does not
/// produce (`corroborates_reduced_mtu`). Interception counts only when the
/// interceptor's own SYN is part of it: with the UA's OS in the SYN it runs on
/// the device (antivirus, AdGuard), and a GTP-clamped carrier under it is not a
/// VPN. Nor does a WebRTC address beside UDP the TURN endpoint saw from the
/// connection's network: a carrier numbers phones from its own space and pools
/// their NAT addresses. `merge` and v21 both ask this.
pub(crate) fn confirms_mss_only(points: u32, reason: &str, interceptor_syn: bool) -> bool {
    let code = detection_signal(reason).code;
    points > 0
        && corroborates_reduced_mtu(code)
        && (code != "network.interception" || interceptor_syn)
        && reason != WEBRTC_OWN_UDP_REASON
}

pub(crate) fn axis_of(code: &str) -> Axis {
    if group_of(code).is_some() {
        Axis::Anonymity
    } else if code == "none" || code.starts_with("coverage.") {
        Axis::None
    } else {
        Axis::Automation
    }
}

/// Which rung of the RTT ladder the first latency finding stood on, for the
/// decision log lines (`rtt_src=`): the /ws median or pair, the h3 per-IP
/// fallback, an h3 connection's own QUIC RTT, the app RTT (its gap tiers are
/// `network.relay_leg`), or a connection's own SYN; `-` without one.
pub(crate) fn rtt_source(reasons: &[String]) -> &'static str {
    for reason in reasons {
        let code = detection_signal(reason).code;
        if matches!(code, "network.app_rtt" | "network.relay_leg") {
            return "app";
        }
        if code != "network.geo_rtt" {
            continue;
        }
        return if reason.starts_with("WebSocket TCP pair ") {
            "ws_pair"
        } else if reason.starts_with("WebSocket TCP ") {
            "ws_median"
        } else if reason.starts_with("H3 per-IP ") {
            "h3_ip"
        } else if reason.starts_with("QUIC ") {
            "quic"
        } else {
            "syn"
        };
    }
    "-"
}

/// How `merge` opens an interception finding seen only in the SYN's IP
/// headers.
const PATH_FILTER: &str = "Intercepting proxy or filter on the path";

/// Short labels for the anonymity flags shown beside the verdict.
fn anonymity_flag(code: &str, reason: &str) -> Option<&'static str> {
    Some(match code {
        "network.vpn_proxy" => "VPN",
        "network.datacenter" => "datacenter",
        "network.proxy_header" => "proxy",
        "network.interception" if reason.starts_with(PATH_FILTER) => "proxy",
        "network.interception" => "TLS interception",
        "network.tcp_relay" | "network.relay_leg" => "relay",
        "network.dns" => "DNS leak",
        "network.webrtc_split" if reason == WEBRTC_OWN_UDP_REASON => "WebRTC address",
        "network.webrtc_split" | "network.udp_egress" => "UDP leak",
        "network.ipv6_leak" => "IPv6 leak",
        "network.geo_rtt" | "network.app_rtt" | "network.geo_rtt_timezone" => "tunnel latency",
        "network.mtu" => "reduced MTU",
        "network.hop_count" => "nearby exit",
        "network.rdns" => "reverse DNS",
        "network.no_asn" => "no ASN record",
        "protocol.http3" => "no QUIC",
        "consistency.locale" => "locale mismatch",
        _ => return None,
    })
}

/// The anonymity score and flags of a set of `(points, reason)` findings:
/// per group the strongest finding, capped; findings of other axes ignored.
/// The extreme-RTT-plus-remote-timezone bonus corroborates the RTT finding, so
/// it adds to its group instead of competing with it.
pub(crate) fn anonymity_of(findings: &[(u32, String)]) -> (u32, Vec<&'static str>) {
    let mut groups = [0u32; 3];
    let mut bonus = [0u32; 3];
    let mut flags = Vec::new();
    for (points, reason) in findings {
        let code = detection_signal(reason).code;
        if let Some(group) = group_of(code) {
            if code == "network.geo_rtt_timezone" {
                bonus[group.index()] += points;
            } else {
                let slot = &mut groups[group.index()];
                *slot = (*slot).max(*points);
            }
            if let Some(flag) = anonymity_flag(code, reason)
                && !flags.contains(&flag)
            {
                flags.push(flag);
            }
        }
    }
    let total: u32 = [Group::Tunnel, Group::Rtt, Group::Locale]
        .iter()
        .map(|g| (groups[g.index()] + bonus[g.index()]).min(g.cap()))
        .sum();
    (total.min(100), flags)
}

/// One scored observation: its points, the reasons it explains (all of one
/// code family), the modality it counts for in the block gate, and whether it
/// is a transport-stack mismatch an intercepting proxy also produces.
struct Hit {
    points: u32,
    reasons: Vec<String>,
    modality: &'static str,
    transport: bool,
    /// The SYN against the UA (another OS's stack, a scanner-shaped SYN): the
    /// stack of whichever machine opened the TCP connection.
    tcp_stack: bool,
    /// Counts for the two-modality block gate.
    gate: bool,
    /// Points another hit carries for the same fact; they still count for
    /// this hit's modality.
    folded: u32,
    /// A UA switcher's trace: the points of the GREASE brand its rewrite also
    /// wrote, which the brand keeps (`merge`).
    brand: u32,
}

impl Hit {
    fn new(points: u32, reasons: Vec<String>, modality: &'static str) -> Self {
        Hit {
            points,
            reasons,
            modality,
            transport: false,
            tcp_stack: false,
            gate: true,
            folded: 0,
            brand: 0,
        }
    }
}

#[derive(Default)]
struct Tally {
    hits: Vec<Hit>,
}

impl Tally {
    fn add(&mut self, points: u32, reason: impl Into<String>, modality: &'static str) {
        self.hits
            .push(Hit::new(points, vec![reason.into()], modality));
    }

    fn add_transport(&mut self, points: u32, reason: impl Into<String>) {
        self.hits.push(Hit {
            transport: true,
            ..Hit::new(points, vec![reason.into()], "net")
        });
    }

    fn add_tcp_stack(&mut self, points: u32, reason: impl Into<String>) {
        self.hits.push(Hit {
            transport: true,
            tcp_stack: true,
            ..Hit::new(points, vec![reason.into()], "net")
        });
    }

    fn add_all(&mut self, points: u32, reasons: Vec<String>, modality: &'static str) {
        if !reasons.is_empty() {
            self.hits.push(Hit::new(points, reasons, modality));
        }
    }

    fn axis(hit: &Hit) -> Axis {
        axis_of(detection_signal(&hit.reasons[0]).code)
    }

    /// The automation score of these hits, the action the ≥2-modality gate
    /// leaves it, and the points per modality the gate counted.
    fn automation<'a>(
        hits: impl IntoIterator<Item = &'a Hit>,
        decisive: bool,
    ) -> (u32, &'static str, Vec<(&'static str, u32)>) {
        let hits: Vec<&Hit> = hits
            .into_iter()
            .filter(|h| Tally::axis(h) == Axis::Automation)
            .collect();
        let mut server_points = 0u32;
        let mut client_points = 0u32;
        for hit in &hits {
            if hit.modality == "client" {
                client_points += hit.points;
            } else {
                server_points += hit.points;
            }
        }
        // Client-side contribution is capped so it can co-exist with, but not
        // dwarf, the network-layer verdict. Reported on a 1..=100 scale (1 =
        // clean): a spotless connection still shows a floor of 1 rather than 0.
        let score = (server_points + client_points.min(70)).clamp(1, 100);
        // A UA switcher's rewrite counts once here too: all of it in its
        // trace's modality, the brand adding nothing, or in its GREASE brand's,
        // the trace adding nothing, whichever corroborates. Either half alone
        // counts so, so reporting the other never weakens the gate.
        let traced = hits.iter().any(|h| h.brand > 0);
        let gate = |in_trace: bool| {
            let mut points: std::collections::BTreeMap<&'static str, u32> =
                std::collections::BTreeMap::new();
            for hit in hits.iter().filter(|h| h.gate) {
                let is_brand = traced && hit.reasons.iter().all(|r| r == GREASE_BRAND_REASON);
                let weight = match in_trace {
                    true if is_brand => 0,
                    true => hit.points + hit.folded + hit.brand,
                    false if hit.brand > 0 => 0,
                    false => hit.points + hit.folded,
                };
                *points.entry(hit.modality).or_default() += weight;
            }
            points
        };
        // A hard block needs corroboration from two independent modalities
        // unless a decisive lone signal fired; otherwise downgrade to challenge.
        // A modality corroborates only with real weight of its own: a lone
        // weak finding (one image still loading, an empty plugin list) beside
        // a single-modality cluster is not a second, independent source.
        let corroborating = |points: &std::collections::BTreeMap<&'static str, u32>| {
            points
                .values()
                .filter(|&&p| p >= CORROBORATION_FLOOR)
                .count()
        };
        let mut modality_points = gate(true);
        if traced && corroborating(&modality_points) < 2 {
            let in_brand = gate(false);
            if corroborating(&in_brand) >= 2 {
                modality_points = in_brand;
            }
        }
        let action = match action_for(score) {
            "block" if corroborating(&modality_points) < 2 && !decisive => "challenge",
            action => action,
        };
        let modalities = modality_points
            .into_iter()
            .filter(|&(_, p)| p > 0)
            .map(|(m, p)| (m, if m == "client" { p.min(70) } else { p }))
            .collect();
        (score, action, modalities)
    }
}

/// What a verdict scores: the first paint (the page, `GET /me`), the page's
/// own report (`POST /me`), or a page whose report never came
/// ([`merge_unreported`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    FirstPaint,
    Report,
    /// `prefetch`: the browser fetched the page ahead of a navigation
    /// (`Sec-Purpose: prefetch`, or `prefetch;prerender`), so no report was
    /// due.
    Unreported {
        prefetch: bool,
    },
}

/// A page whose probe did not report within `honeypot::REPORT_DEADLINE`.
const UNREPORTED_REASON: &str = "Page loaded but its probe never reported (no verdict request within 30 s): a client that fetches pages without running them, or a tab closed or never shown";

/// [`UNREPORTED_REASON`]'s points beside other automation evidence; below
/// [`CORROBORATION_FLOOR`], so never a block modality.
const UNREPORTED_POINTS: u32 = 8;

/// Two mutually exclusive CSS `pointer` beacons requested. Dark Reader's
/// `fetch()` of every beacon shows it too where the UA sends no Fetch Metadata:
/// elsewhere a script's fetch of a beacon is no decoy hit beside the page's
/// image loads ([`crate::honeypot::DecoyFetch`]).
pub(crate) const DECOY_BEACON_CONFLICT: &str = "Fetched decoy images for mutually exclusive CSS media queries (images fetched without rendering; server-verified)";

pub fn merge(server: ServerSignals, client: Option<&ClientSignals>, enforce_h3: bool) -> MeVerdict {
    let stage = if enforce_h3 {
        Stage::Report
    } else {
        Stage::FirstPaint
    };
    merge_at(server, client, stage)
}

/// The server-only verdict on a page load whose probe never reported
/// (`web_service::log_unreported_pages`): what the page request showed, its
/// connection's stacks and the decoy beacons the CSS engine fetched, and the
/// missing report as a weak finding of its own.
pub(crate) fn merge_unreported(server: ServerSignals, prefetch: bool) -> MeVerdict {
    merge_at(server, None, Stage::Unreported { prefetch })
}

fn merge_at(mut server: ServerSignals, client: Option<&ClientSignals>, stage: Stage) -> MeVerdict {
    let enforce_h3 = stage == Stage::Report;
    let unreported = matches!(stage, Stage::Unreported { .. });
    // Every verdict, GET or POST and every UA, so the log sees each clock.
    server.tcp_clock_class = load_clock_class(&server);
    server.rtt_budget = rtt_budget(&server);
    // The batch supersedes a noisy individual /me handshake, including a prior
    // geo penalty computed before token-bound measurements were attached.
    if ws_tcp_agreed(&server).is_some() {
        server.geo_delta = 0;
        server.geo_reason.clear();
    }
    // Without the page's report (the first paint, `GET /me`, a page that never
    // reported) a relay in front of a real browser and a spoofed UA look the
    // same.
    if !enforce_h3 && server.final_label == "OS_MISMATCH" {
        server.base_score = server
            .base_score
            .min(crate::web_service::OS_MISMATCH_UNDECIDED_MAX);
        server.base_reason = if unreported {
            crate::web_service::OS_MISMATCH_UNREPORTED
        } else {
            crate::web_service::OS_MISMATCH_UNDECIDED
        }
        .into();
    }
    let mut tally = Tally::default();
    // Tunnel findings that rest on a clamped MSS alone; added at the end, and
    // only beside independent path evidence (see `corroborates_reduced_mtu`).
    let mut mss_only: Vec<(u32, String)> = Vec::new();
    let syn_mismatch = foreign_syn_label(&server.final_label);
    if !server.base_reason.is_empty() && server.base_reason != "Device: OK; Conn: clean" {
        if syn_mismatch {
            tally.add_tcp_stack(server.base_score, server.base_reason.clone());
        } else if mss_only_vpn_label(&server.final_label) {
            mss_only.push((server.base_score, server.base_reason.clone()));
        } else {
            tally.add(server.base_score, server.base_reason.clone(), "net");
        }
    }
    // Extra IP headers on the SYN: a crafted packet, or a DPI-circumvention
    // tool or leaked operator telemetry on a person's path, so a transport
    // finding the rendered-page collapse can absorb. Beside a crafted SYN it
    // adds nothing, nor beside fragmentation, which names the IP layer
    // already.
    if let Some(reason) = server.syn_ip_anomaly
        && server.final_label != "BOT_SCANNER"
        && !server.syn_fragmented
    {
        tally.add_transport(40, reason);
    }
    // A SYN sent in IP fragments: fragmented past the last TCP-terminating
    // proxy, by the client or its network, so not a transport finding (it keeps
    // a rendered page from collapsing other mismatches into interception). That
    // proxy may still be on the device: TLS inspection behind a router that
    // fragments SYNs lands in challenge. Never decisive. A crafted-SYN label
    // counts it already.
    if server.syn_fragmented && !matches!(server.final_label.as_str(), "BOT_SCANNER" | "SPARSE_SYN")
    {
        tally.add(40, crate::p0f_fp::FRAGMENTED_SYN, "net");
    }

    // ---- ≥2-modality action gate ----
    // Block requires two INDEPENDENT automation modalities to concur (passive
    // `net` fingerprint, `behavior` timing, server-verified `honeypot`, `client`
    // JS), each with `CORROBORATION_FLOOR` points. A few lone signals are
    // decisive enough to block alone (crafted-SYN scanner,
    // navigator.webdriver); they still need the block score.
    let mut decisive = server.base_score >= 90 || server.final_label.contains("SCANNER");

    // Geo-vs-RTT.
    if server.geo_delta > 0 && !server.geo_reason.is_empty() {
        tally.add(server.geo_delta, server.geo_reason.clone(), "net");
    }

    // `/me` can arrive over H3 (no exact TCP RTT), while its token-bound `/ws`
    // flow is TCP and has an exact handshake measurement. Score that connection
    // against the same country profile instead of using it only as an APP ratio.
    let (ws_tcp_delta, ws_tcp_reason) = ws_tcp_geo_penalty(&server);
    if ws_tcp_delta > 0 {
        tally.add(ws_tcp_delta, ws_tcp_reason, "net");
    }
    let connection_geo_rtt_fired = server.geo_delta > 0 || ws_tcp_delta > 0;

    // WebSocket app-layer RTT vs passive TCP RTT + geo floor (terminating-proxy
    // triangulation).
    let app_rtt_extreme = high_app_rtt_detected(&server);
    // The leg hidden behind the handshake is not the leg geo-RTT judges, so
    // it is found beside it too; both sit in the Rtt group, so the anonymity
    // takes the larger one and the automation axis sees neither. Beside geo
    // it needs the pings' bound: the raw JS time may be the renderer's.
    let relay = relay_leg_finding(&server, connection_geo_rtt_fired, app_rtt_extreme);
    server.relay_leg = relay.as_ref().map(|r| r.2);
    if let Some((points, reason, _)) = relay {
        tally.add(points, reason, "net");
    }
    // One app RTT gives one finding.
    let rung_open = !connection_geo_rtt_fired && server.relay_leg.is_none();
    let (ardelta, arreason) = if rung_open {
        app_rtt_penalty(&server)
    } else {
        (0, "")
    };
    let (rung_delta, rung_reason) = if ardelta > 0 {
        let points = if app_rtt_extreme {
            ardelta.max(crate::geo_rtt::HIGH_GEO_RTT_PENALTY)
        } else {
            ardelta
        };
        (points, arreason)
    } else if rung_open && app_rtt_extreme {
        // Active app-RTT past the country's physical ceiling with no L4/L7 gap: an
        // H3 tunnel (passive geo check disabled — no TCP handshake of its own) or a
        // full tunnel (both legs equal). The WS RTT is this client's own active
        // measurement, so no NAT-neighbour risk. Mirrors the v21 model.
        (
            crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
            "app-RTT above allowed geo range (tunnel/detour likely)",
        )
    } else if rung_open && h3_fallback_setup_extreme(&server) {
        // Last on the ladder: over h3 with no /ws handshake captured, the per-IP
        // RTT may be a NAT neighbour's or a retransmitted handshake, so even with
        // the setup RTT beside it the finding stays moderate.
        (
            crate::geo_rtt::UNCONFIRMED_RTT_PENALTY,
            "H3 per-IP TCP RTT and token-bound setup RTT both exceed geo allowance (unconfirmed single sample)",
        )
    } else {
        (0, "")
    };
    // Over h3 without two agreeing /ws handshakes, the connection's own QUIC
    // RTT stands only when it scores more than the rungs above; on a tie
    // theirs stays.
    let (quic_delta, quic_reason) = quic_rtt_geo_penalty(&server);
    if quic_delta > rung_delta {
        tally.add(quic_delta, quic_reason, "net");
    } else if rung_delta > 0 {
        tally.add(rung_delta, rung_reason, "net");
    }

    // Reduced MTU (only when not already a VPN label).
    let (mdelta, mreason) = mtu_penalty(server.mtu_reduced, &server.final_label);
    if mdelta > 0 {
        mss_only.push((mdelta, mreason.into()));
    }

    // HTTP/3 enforcement (gated; only on /me).
    let (hdelta, hreason) = h3_penalty(&server, enforce_h3);
    if hdelta > 0 {
        tally.add(hdelta, hreason, "net");
    }

    // Same-flow protocol semantics take precedence; weaker TLS heuristics do not
    // stack on top of the same ClientHello. A QUIC stack part stronger than
    // the semantic finding (the 45-point sorted template) raises it instead of
    // being dropped: still one finding, and never collapsed into interception.
    let mut quic_only = false;
    let (tsdelta, tsreason) = tls_semantic_penalty(&server);
    if tsdelta > 0 {
        match server
            .quic_stack
            .as_ref()
            .filter(|(p, _)| quic_stack_scored(&server) && *p > tsdelta)
        {
            Some((points, reason)) => tally.add(*points, format!("{reason}; {tsreason}"), "net"),
            None => tally.add(tsdelta, tsreason, "net"),
        }
    } else {
        // A non-browser network stack shows in several places at once (no
        // GREASE, an old TLS version, another cipher set, another HTTP/2
        // preface): one finding, as strong as its strongest part.
        let mut stack: Vec<(u32, String)> = Vec::new();
        // The TCP hello's parts (GREASE or version, cipher set or library
        // marks, legacy suites): this connection's own, or over HTTP/3 the
        // page load's `/ws` one, whose ALPN and ALPS are never judged
        // (`stack_fp::ja4_mismatch`). v21 adds the same parts.
        if let (Some(ua), Some(hello)) = (server.user_agent.as_deref(), tcp_hello(&server)) {
            let parts = tcp_stack_parts(ua, server.expected_h3, &hello);
            // The page's first paint logged its own hello's line already, not
            // an HTTP/3 page's `/ws` one.
            for (_, reason) in parts.iter().filter(|_| !unreported || !hello.own) {
                log_tls_spoof(&server, ua, &hello, reason);
            }
            stack.extend(parts);
        }
        if let (Some(ua), Some(h2)) = (server.user_agent.as_deref(), server.h2.as_ref())
            && let Some(found) = crate::stack_fp::h2_mismatch(ua, h2)
        {
            stack.push(found);
        }
        // The QUIC parts (HTTP/3 preface; the hello's sorted template, 45, its
        // transport parameters or missing ALPS, 30), counted for
        // `quic_only_interception` below.
        let mut quic_parts = 0;
        if let (Some(ua), Some(h3)) = (server.user_agent.as_deref(), server.h3.as_ref())
            && let Some(found) = crate::stack_fp::h3_mismatch(ua, h3)
        {
            stack.push(found);
            quic_parts += 1;
        }
        if quic_stack_scored(&server)
            && let Some(found) = &server.quic_stack
        {
            stack.push(found.clone());
            quic_parts += 1;
        }
        // Last, so a tie leaves the joined finding the code of the part it
        // ties with (QUIC transport parameters: protocol.quic_fingerprint).
        let (kdelta, kreason) = key_share_penalty(&server);
        if kdelta > 0 {
            stack.push((kdelta, kreason.into()));
        }
        quic_only = quic_parts > 0 && quic_parts == stack.len();
        if let Some(points) = stack.iter().map(|(p, _)| *p).max() {
            stack.sort_by_key(|(p, _)| std::cmp::Reverse(*p));
            let reason: Vec<String> = stack.into_iter().map(|(_, r)| r).collect();
            tally.add_transport(points, reason.join("; "));
        }
    }

    // The TLS server name and the Host, which a browser takes from one URL.
    // Set apart by a script, or by a fronting proxy in front of a browser.
    if let Some((points, reason)) = &server.sni_host {
        tally.add_transport(*points, reason.clone());
    }

    // Datacenter/hosting-origin (ASN) check.
    let (adelta, areason) = asn_penalty(&server);
    if adelta > 0 {
        tally.add(adelta, areason, "net");
    }

    // What the address's own reverse name says, beside the ASN.
    if let Some((points, reason)) =
        crate::rdns::finding(server.rdns.as_ref(), server.datacenter, server.expected_h3)
    {
        tally.add(points, reason, "net");
    }

    // Network-distance (TTL hop count) co-location check.
    let (hpdelta, hpreason) = hops_penalty(&server);
    if hpdelta > 0 {
        tally.add(hpdelta, hpreason, "net");
    }

    // TCP timestamp clock-frequency plausibility (crafted/emulated stack).
    let (tfdelta, tfreason) = ts_freq_penalty(&server);
    if tfdelta > 0 {
        tally.add(tfdelta, tfreason, "net");
    }

    // Fetch-Metadata (Sec-Fetch-*) presence for a browser UA.
    let (fmdelta, fmreason) = fetch_metadata_penalty(&server);
    if fmdelta > 0 {
        tally.add(fmdelta, fmreason, "net");
    }

    // Client hints vs User-Agent; the platform mismatch above already covers
    // the same headers.
    if !server.ua_ch_platform_mismatch
        && let Some((delta, reason)) = &server.client_hints
    {
        tally.add(*delta, reason.clone(), "net");
    }

    // DNS-leak (resolver-geo vs connection-geo) check.
    let (ddelta, dreason) = dns_penalty(&server);
    if ddelta > 0 {
        tally.add(ddelta, dreason, "net");
    }

    // WebRTC left from another address than the HTTP connection.
    let udp = server.udp_view();
    if let Some(reason) = udp_egress_split(&udp) {
        tally.add(25, reason, "net");
    }
    // Its IPv6 traffic from another kind of network than the IPv4 connection.
    if let Some(reason) = ipv6_leak(&udp) {
        tally.add(25, reason, "net");
    }

    // HTTP proxy/forwarding-header leak.
    let (pxdelta, pxreasons) = proxy_penalty(&server);
    tally.add_all(pxdelta, pxreasons, "net");

    // Behavioral request-timing anomalies (rate + cadence).
    let (bdelta, breasons) = behavior_penalty(&server);
    tally.add_all(
        bdelta,
        breasons.into_iter().map(String::from).collect(),
        "behavior",
    );

    // Server-verified honeypot images. Only evaluated on /me (`enforce_h3`), never
    // on the first paint — at render time the images haven't loaded yet. A real
    // browser fetches the required images, though a lazy one may still be loading
    // when /me leaves, so a partial count is scored after the interception check.
    // Fetching none means a scraper, or a browser with images turned off.
    let mut late_decoys: Option<Hit> = None;
    if enforce_h3 && server.expected_h3 && server.honeypot_total > 0 {
        if server.honeypot_loaded == 0 {
            // A browser with images turned off fetches none either, and so do
            // scrapers that save bandwidth the same way: the points stay.
            tally.add(
                15,
                "Fetched 0 tracked page images (server-verified: a scraper, or a browser with images turned off)",
                "honeypot",
            );
        } else if server.honeypot_loaded < server.honeypot_total {
            // Added after the interception check below: one required image
            // still in flight when /me left is page timing, not a scraper.
            late_decoys = Some(Hit::new(
                6,
                vec![format!(
                    "Fetched only {}/{} tracked page images (server-verified)",
                    server.honeypot_loaded, server.honeypot_total
                )],
                "honeypot",
            ));
        }
    }

    // Decoys a rendering browser never requests: the lazy image clipped out of
    // any reachable view, or a second, mutually exclusive CSS `pointer` beacon.
    // The trap needs the probe's own report of a page that stayed visible: with
    // scripting off every browser loads lazy images eagerly, and a page that
    // was hidden is not scored for it.
    let lazy_trap = server.honeypot_trap
        && server.expected_h3
        && native_lazy_loading(server.user_agent.as_deref())
        && client.is_some_and(|c| c.js.reported && !c.assets.page_hidden);
    // A page a CSS engine laid out, as the relay and the interception collapse
    // below need it: every lazy-in-view decoy requested, which only the cascade
    // tells apart from the trap, and the trap left alone. The trap counts here
    // even on a page that says it was hidden: the claim is the client's, and a
    // client claim never takes evidence away. A hidden or prerendered Chrome
    // 133+ page requests no lazy image until it is shown, and the trap never;
    // Chromium 132 and older request the trap too, so such a background tab
    // behind a relay stays undecided. The probe asks for its first verdict only
    // once the page has been shown, its in-view decoys out (`seen()`).
    let laid_out = server.honeypot_in_view
        && !(server.honeypot_trap && native_lazy_loading(server.user_agent.as_deref()));
    // The beacons are the CSS engine's own word, so they count on a page
    // that never reported too; the trap needs that report.
    let decoys_judged = enforce_h3 || unreported;
    if decoys_judged && (lazy_trap || server.honeypot_css_conflict) {
        tally.add(
            20,
            if lazy_trap {
                "Fetched a lazy decoy image no browser can bring into view (images fetched without rendering; server-verified)"
            } else {
                DECOY_BEACON_CONFLICT
            },
            "honeypot",
        );
    }

    // The input device as the CSS engine reported it through the beacons.
    if decoys_judged && let Some(reason) = css_device_conflict(&server) {
        tally.add(12, reason, "honeypot");
    }
    let shadow: Vec<(&'static str, bool)> = decoys_without_pointer(&server, client, enforce_h3)
        .map(|fired| (DECOY_NO_POINTER, fired))
        .into_iter()
        .chain(server.page_then_me.map(|fired| (PAGE_THEN_ME, fired)))
        .chain(
            client
                .zip(server.user_agent.as_deref())
                .and_then(|(c, ua)| crate::device_ref::too_fast_for_a_phone(c, ua))
                .map(|fired| (PHONE_SPEED, fired)),
        )
        .collect();
    debug_assert!(shadow.iter().all(|(rule, _)| SHADOW_RULES.contains(rule)));

    // Client-reported signals.
    let client_seen = client.is_some();
    if let Some(c) = client {
        for (points, reasons) in client_findings(c, &server) {
            tally.add_all(points, reasons, "client");
        }
        if c.js.webdriver {
            decisive = true; // navigator.webdriver lifts the two-source requirement
        }
    }

    // A GREASE brand Chromium cannot write beside another trace of a UA
    // switcher: its header rule writes sec-ch-ua with the User-Agent, and its
    // content script, which never reaches workers, rewrites navigator in the
    // page. One rewrite: it counts once, with the stronger finding's points,
    // in one modality (`Tally::automation`). The trace is navigator.userAgent
    // against the header (content script off), or the page's navigator
    // override when it rewrote the UA: a page UA a worker does not share, or
    // a replaced userAgent getter (no worker answered, or the profile is the
    // browser's own UA). Stealth's CDP override reaches workers and replaces
    // no getter: it keeps both. The brand is server-observed and keeps its
    // points; the trace, a client report under the client cap, adds only what
    // it has beyond them, so reporting it never lowers the score.
    let mut grease_trace: Option<(usize, usize)> = None;
    if let Some(c) = client
        && let Some(grease) = tally
            .hits
            .iter()
            .position(|h| h.reasons.iter().all(|r| r == GREASE_BRAND_REASON))
    {
        let page = &c.contexts.main.ua;
        let page_ua_rewritten = c.contexts.non_native.iter().any(|n| n == "userAgent")
            || c.contexts
                .worker
                .as_ref()
                .is_some_and(|w| !page.is_empty() && !w.ua.is_empty() && *page != w.ua);
        let same_rewrite = |h: &Hit| {
            h.reasons[0] == UA_CONFLICT_REASON
                || page_ua_rewritten
                    && detection_signal(&h.reasons[0]).code == "consistency.navigator_override"
        };
        if let Some(trace) = tally.hits.iter().position(same_rewrite) {
            let brand = tally.hits[grease].points;
            let hit = &mut tally.hits[trace];
            hit.points = hit.points.saturating_sub(brand);
            hit.brand = brand;
            grease_trace = Some((grease, trace));
        }
    }

    // A SYN that is not the UA's OS (or scanner-shaped): the browser lies
    // about its OS, or another machine opened the TCP connection for it (proxy
    // VPN apps, Private Relay, corporate proxies, VM NAT, satellite PEPs). The
    // browser's own signals decide. The body is client-controlled, so a relay
    // also needs server-verified rendering: a decoy fetched, the CSS pointer
    // beacon and a laid-out page. A TLS-inspecting proxy adds TLS/h2
    // mismatches of its own; they stay as they are, for the collapse below.
    // The worker's OS is asked apart from the page's views, which a client may
    // leave out.
    let ua_os = platform_family(server.user_agent.as_deref().unwrap_or(""));
    let worker_other_os =
        client.is_some_and(|c| c.contexts.reported && worker_names_another_os(c, ua_os));
    let mut relay = false;
    if tally.hits.iter().any(|h| h.tcp_stack) {
        let identity = worker_other_os
            || tally.hits.iter().any(|h| {
                h.points > 0
                    && !h.transport
                    && Tally::axis(h) == Axis::Automation
                    && contradicts_its_identity(h, client, server.user_agent.as_deref())
            });
        let seen = enforce_h3
            && client.is_some_and(|c| c.js.reported)
            && !lazy_trap
            && !server.honeypot_css_conflict
            && !(server.honeypot_total > 0 && server.honeypot_loaded == 0);
        relay = !identity
            && seen
            && client.is_some_and(|c| c.contexts.reported && c.contexts.worker.is_some())
            && server.honeypot_loaded > 0
            && server.css_pointer.is_some()
            && laid_out;
        if relay {
            // Extra IP headers on the relay's SYN are the relay's too
            // (`relay_fact`), no interception or tunnel evidence of their own.
            tally
                .hits
                .retain(|h| !h.tcp_stack && server.syn_ip_anomaly != Some(h.reasons[0].as_str()));
        } else if !identity && seen {
            // Undecided (a slow relay: the worker timed out, decoys still
            // loading, a page hidden before it requested its lazy decoys): the
            // points stay, but the mismatch is not a block modality. Nor are
            // the path's other mismatches and the partial decoy load, the same
            // slowness, unless they block without the SYN's OS family: the
            // body that leaves the case undecided is client-controlled, so it
            // never weakens that verdict.
            let without_syn = tally
                .hits
                .iter()
                .filter(|h| !h.tcp_stack)
                .chain(&late_decoys);
            let blocks_without = Tally::automation(without_syn, decisive).1 == "block";
            for hit in tally.hits.iter_mut().chain(&mut late_decoys) {
                if hit.tcp_stack
                    || !blocks_without
                        && (hit.transport
                            || detection_signal(&hit.reasons[0]).code == "behavior.asset_honeypot")
                {
                    hit.gate = false;
                }
            }
        }
    }

    // A real browser behind an intercepting proxy (corporate TLS inspection, a
    // TCP-terminating relay) renders the page normally and says nothing
    // contradictory about itself, yet arrives with the proxy's TCP and TLS
    // stack. When the transport-stack mismatch is the only automation evidence
    // and the decoys show a rendering engine, it is a fact about the path, not
    // about a bot: one anonymity finding replaces those mismatches.
    // The worker comparison must have run and agreed: it is what exposes a
    // headless Linux Chrome wearing a Windows UA, even under a CDP override.
    // A page without its UA's OS fonts (`consistency.os_fonts`) cancels the
    // collapse the same way: a real Windows or Mac browser behind TLS
    // inspection renders them, or its probe measures nothing.
    // One required image is enough beside the CSS pointer beacon and a
    // laid-out page: a lazy one may still be loading when /me leaves. None at
    // all stays the scraper hit and does not collapse. A page that says it was
    // hidden is held to the same layout: the claim is the client's. A POST
    // without Origin may be the same proxy's doing (`path_can_cause`): it
    // stays beside the collapse with its points. So does Windows' WARP
    // adapter (`soft_environment`): the GPU-less VDI behind the proxy.
    // A proxy that terminates TLS can also strip or rewrite Accept-Language:
    // those findings fold into the collapse. A filter that only touched the
    // SYN's IP headers cannot, so beside it they keep their own points, as a
    // `path_can_cause` hit does; a 12-point header finding never cancels the
    // collapse and brings back the SYN's 40.
    // Its server half is also `decoys_rendered`, which v21's collapse reads:
    // keep the two alike.
    let rendered = enforce_h3
        && client
            .is_some_and(|c| c.js.reported && c.contexts.reported && c.contexts.worker.is_some())
        && server.honeypot_loaded > 0
        && server.css_pointer.is_some()
        && laid_out
        && !worker_other_os
        && !server.honeypot_css_conflict;
    // Seen in the SYN's IP headers alone, it is a filter on the path or a
    // DPI-circumvention tool on the device: no TLS was touched.
    let ip_layer_only = tally
        .hits
        .iter()
        .filter(|h| h.transport)
        .all(|h| server.syn_ip_anomaly == Some(h.reasons[0].as_str()));
    let header_hit = |h: &Hit| {
        matches!(
            detection_signal(&h.reasons[0]).code,
            "consistency.accept_language" | "consistency.accept_language_missing"
        )
    };
    let folds = |h: &Hit| h.transport || (!ip_layer_only && header_hit(h));
    let only_transport = tally
        .hits
        .iter()
        .filter(|h| {
            h.points > 0
                && Tally::axis(h) == Axis::Automation
                && !path_can_cause(h)
                && !soft_environment(h)
                && !header_hit(h)
        })
        .all(|h| h.transport);
    let mut quic_only_interception = false;
    if rendered && only_transport && tally.hits.iter().any(|h| h.transport) {
        // Seen in the QUIC layers alone, the "proxy" may be a phone app's own
        // QUIC stack on a GTP-clamped carrier path: no tunnel evidence. A
        // relay's SYN is part of it, so it is not QUIC alone.
        quic_only_interception =
            !relay && quic_only && tally.hits.iter().filter(|h| h.transport).count() == 1;
        // The relay is the same proxy: one finding names both stacks.
        let stack: Vec<String> = relay
            .then(|| relay_fact(&server))
            .into_iter()
            .chain(
                tally
                    .hits
                    .iter()
                    .filter(|h| folds(h))
                    .flat_map(|h| h.reasons.iter())
                    // The proxy may have stripped it: no headless-shell remark.
                    .map(|r| {
                        r.strip_suffix(ACCEPT_LANGUAGE_MISSING_WHY)
                            .unwrap_or(r)
                            .to_owned()
                    }),
            )
            .collect();
        tally.hits.retain(|h| !folds(h));
        let reason = if ip_layer_only {
            path_filter_reason(&stack.join("; "))
        } else {
            interception_reason(&stack.join("; "))
        };
        tally.add(10, reason, "net");
    } else if relay {
        tally.add(10, relay_reason(&relay_fact(&server)), "net");
    }
    // An old kernel's clock under a desktop Linux page: the same relay, seen
    // where the SYN's OS family matches the UA. One relay finding per load.
    if !tally.hits.iter().any(|h| {
        matches!(
            detection_signal(&h.reasons[0]).code,
            "network.tcp_relay" | "network.interception"
        )
    }) && let Some(reason) = clock_relay(&server, client, enforce_h3)
    {
        tally.add(10, reason, "net");
    }

    // The header-OS lie counts once: the TCP mismatch and the browser's own
    // views that contradict the UA's OS are one fact. Each stays listed and
    // counts for its modality; together they add the strongest one's points. A
    // UA switcher's GREASE brand paired with a trace above is that lie only
    // when its trace is, and the trace weighs what it did before the pairing
    // (the TCP hit stays, so neither the relay nor the collapse removed a hit
    // since).
    if server.final_label == "OS_MISMATCH"
        && let Some(tcp) = tally.hits.iter().position(|h| h.tcp_stack)
    {
        let ua_family = server
            .user_agent
            .as_deref()
            .map_or("other", ua_platform_family);
        let weight = |h: &Hit| h.points + h.folded + h.brand;
        let lies: Vec<usize> = (0..tally.hits.len())
            .filter(|&i| {
                let h = match grease_trace {
                    Some((grease, trace)) if grease == i => &tally.hits[trace],
                    _ => &tally.hits[i],
                };
                i != tcp
                    && weight(h) > 0
                    && !h.transport
                    && Tally::axis(h) == Axis::Automation
                    && tells_the_header_os_lie(h, client, ua_family)
            })
            .collect();
        if let Some(strongest) = lies.iter().map(|&i| weight(&tally.hits[i])).max() {
            tally.hits[tcp].points = tally.hits[tcp].points.max(strongest);
            for i in lies {
                tally.hits[i].folded += tally.hits[i].points;
                tally.hits[i].points = 0;
            }
        }
    }
    tally.hits.extend(late_decoys);

    // An address with no ASN record, only beside the clamp it confirms.
    if server.asn_unlisted && !mss_only.is_empty() {
        tally.add(NO_ASN_POINTS, NO_ASN_REASON, "net");
    }
    // The interceptor's own SYN: a foreign one, unless the interception was
    // seen in the QUIC layers alone. A `UNIX_VPN` label whose MSS no carrier
    // sends confirms itself (`mtu_reduced` holds only for an exact MSS).
    let vpn_mss = server
        .ip
        .parse()
        .is_ok_and(|ip| vpn_only_mss(&server.final_label, server.mss, server.mtu_reduced, ip));
    if vpn_mss
        || tally.hits.iter().any(|h| {
            confirms_mss_only(
                h.points,
                &h.reasons[0],
                syn_mismatch && !quic_only_interception,
            )
        })
    {
        for (points, reason) in mss_only.drain(..) {
            let points = confirmed_vpn_points(&server.final_label, points, server.datacenter);
            tally.add(points, reason, "net");
        }
    }

    // A page that never reported is what a scanner fetching pages without
    // running them leaves, and also what a person leaves who closed the tab
    // at once or never showed it (a background tab), or runs no scripts:
    // alone it scores nothing. It adds a little beside automation evidence
    // of the server's own, but not beside what a relay or TLS inspection in
    // front of a browser shows too (the SYN and every other transport
    // finding, which a page's report would collapse into interception), nor
    // beside the beacon conflict an extension's fetches cause where the UA
    // sends no Fetch Metadata (every beacon requested without
    // `Sec-Fetch-Dest`), nor beside a UA that says it is no browser. A
    // prefetch was never meant to report.
    if stage == (Stage::Unreported { prefetch: false }) {
        let beside = tally.hits.iter().any(|h| {
            h.points > 0
                && !h.transport
                && !(h.reasons[0] == DECOY_BEACON_CONFLICT
                    && server.honeypot_css_conflict_unlabelled)
                && Tally::axis(h) == Axis::Automation
                && detection_signal(&h.reasons[0]).code != "browser.non_browser_ua"
        });
        let points = if beside { UNREPORTED_POINTS } else { 0 };
        tally.add(points, UNREPORTED_REASON, "behavior");
    }

    // ---- the two axes ----
    let (score, action, modalities) = Tally::automation(&tally.hits, decisive);
    let mut anonymity_findings = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    for hit in &tally.hits {
        if Tally::axis(hit) == Axis::Anonymity {
            anonymity_findings.push((hit.points, hit.reasons[0].clone()));
        }
        reasons.extend(hit.reasons.iter().cloned());
    }
    let (anonymity, anonymity_flags) = anonymity_of(&anonymity_findings);
    // Not beside any automation point, however small, nor a relay or a leak,
    // which the clamp does not wait for.
    let roaming = client
        .filter(|_| {
            !mss_only.is_empty()
                && modalities.is_empty()
                && !anonymity_flags
                    .iter()
                    .any(|f| matches!(*f, "relay" | "IPv6 leak"))
        })
        .and_then(|c| roaming_in(&server, c));
    if reasons.is_empty() {
        reasons.push("No risk signals detected".into());
    }

    let mut evidence_families = Vec::new();
    if server.fp_exact || server.protocol == "h3" {
        evidence_families.push("transport");
    }
    if server.rtt_exact || server.ws_rtt_valid {
        evidence_families.push("rtt");
    }
    if server.ja4_exact || server.sibling_hello.is_some() {
        evidence_families.push("tls");
    }
    if server.geo_cc.is_some() {
        evidence_families.push("geo");
    }
    if client_seen {
        evidence_families.push("browser");
    }
    let evidence_confidence = evidence_confidence(
        evidence_families.len(),
        server.may_have_missed() && action == "clean",
    );
    let insufficient_evidence = evidence_families.len() < 2;

    let signals = reasons
        .iter()
        .map(|reason| detection_signal(reason))
        .collect();
    MeVerdict {
        policy_version: POLICY_VERSION,
        action,
        score,
        anonymity,
        anonymity_flags,
        roaming,
        site_risk: contextual_site_risk(score, anonymity),
        reasons,
        signals,
        protocol: server.protocol,
        expected_h3: server.expected_h3,
        h3_active: h3_enabled(),
        client_seen,
        evidence_confidence,
        evidence_families,
        insufficient_evidence,
        modalities,
        gated: action != action_for(score),
        shadow,
        server,
    }
}

/// A finding in which the browser contradicts its own request (UA, platform,
/// client hints, device class, WebGPU vs WebGL, the OS's fonts) or shows
/// automation (driver properties and markers, a consent click faster than
/// reaction). A relay changes the TCP connection, never these, so beside a
/// TCP-stack mismatch they make it a spoofed browser. Privacy and accessibility
/// extensions leave the header's identity alone (getter wrappers, timezone or
/// screen spoofers, link-hint clicks): their findings keep their own points and
/// decide nothing here. So do the rules people can trigger too, which are never
/// decisive: activation without input (bookmarklets, keyboard extensions),
/// DevTools clicks (assistive extensions through `chrome.debugger`) and the
/// media-codec brand check (Vivaldi as "Chrome" on Windows N, embedded
/// browsers). So do the page's own client hints
/// (`consistency.client_hints_js`): DevTools presets and forks set them without
/// changing the header's OS. So does a GREASE brand Chromium cannot write: a
/// defect of the header, not a contradiction of it.
fn contradicts_its_identity(hit: &Hit, client: Option<&ClientSignals>, ua: Option<&str>) -> bool {
    let differ =
        |page: &str, worker: &str| !page.is_empty() && !worker.is_empty() && page != worker;
    hit.reasons.iter().any(|r| {
        names_another_identity(r)
            || r.starts_with("Page navigator differs from a worker's")
                && client.is_some_and(|c| {
                    let page = &c.contexts.main;
                    c.contexts.worker.as_ref().is_some_and(|w| {
                        differ(&page.ua, &w.ua)
                            || worker_platform_differs(
                                ua,
                                c.js.max_touch_points,
                                &page.platform,
                                &w.platform,
                            )
                    }) || shared_browser(c, ua).is_some()
                })
    })
}

/// [`contradicts_its_identity`] of one reason, except the page's navigator
/// against its worker's, which needs the page's report. v21's relay asks it.
pub(crate) fn names_another_identity(reason: &str) -> bool {
    match detection_signal(reason).code {
        "consistency.client_hints" => reason != GREASE_BRAND_REASON,
        "consistency.device_reference" => !crate::device_ref::may_be_rosetta(reason),
        "consistency.user_agent"
        | "consistency.platform"
        | "consistency.input_device"
        | "consistency.gpu_api"
        | "consistency.os_fonts"
        | "consistency.os_user_agent"
        | "automation.native_patch"
        | "automation.webdriver"
        | "automation.driver_property"
        | "automation.driver_marker"
        | "automation.instant_click"
        | "behavior.decoy_trap" => true,
        // A POST without Origin alone: `path_can_cause`.
        "protocol.fetch_metadata" => reason != POST_WITHOUT_ORIGIN_REASON,
        _ => false,
    }
}

/// A POST without `Origin` beside a valid Fetch-Metadata tuple: a client that
/// set the tuple by hand, or a real browser behind a proxy or extension that
/// strips `Origin`. A path element can cause it (unlike a missing tuple or
/// `Sec-Fetch-User`), so it says nothing about the browser's identity and
/// never cancels a collapse into the path: it keeps its own 10 points.
fn path_can_cause(hit: &Hit) -> bool {
    hit.reasons.iter().all(|r| r == POST_WITHOUT_ORIGIN_REASON)
}

/// Windows' WARP adapter: a fact about where the browser runs (a GPU-less VM,
/// VDI or remote desktop), not about what it is, and such managed desktops are
/// often the ones behind a TLS-inspecting proxy. A driven browser gains nothing
/// by it: a hardware GPU's name, its own or a replaced one, collapses already.
/// So it never cancels a collapse into the path: it keeps its own points, as a
/// `path_can_cause` hit does. Not with WARP's limits finding in the same hit (a
/// renderer string replaced over SwiftShader), nor any other `browser.*`
/// finding: no WebGL at all is what headless Firefox gets on a GPU-less host
/// and a driven Chromium from one switch (`--disable-webgl`), though a GPU-less
/// Linux desktop shows it too, and pays for it behind TLS inspection; the rest
/// are headless or fabricated values. An Intel Chrome under Rosetta is as real
/// (`device_ref::may_be_rosetta`), and an open DevTools window is a developer's,
/// whose own debugging proxy the path may be.
fn soft_environment(hit: &Hit) -> bool {
    hit.reasons.iter().all(|r| {
        matches!(
            detection_signal(r).code,
            "browser.software_gpu" | "automation.devtools_client"
        ) || crate::device_ref::may_be_rosetta(r)
    })
}

/// The collapsed transport-stack finding of a page that rendered (`merge`;
/// v21 words its own the same way): `network.interception`, anonymity.
pub(crate) fn interception_reason(stack: &str) -> String {
    format!(
        "Intercepting proxy between the browser and us: the page rendered normally, but the network stack is not the browser's ({stack})"
    )
}

/// The same finding seen in the SYN's IP headers alone: no TLS was touched.
pub(crate) fn path_filter_reason(stack: &str) -> String {
    format!(
        "{PATH_FILTER} between the browser and us: the page rendered normally, but its SYN is not as the browser's stack sent it ({stack})"
    )
}

/// The server-verified half of `merge`'s `rendered`, for v21's collapse,
/// which reads the page through its token: a required decoy fetched, one CSS
/// pointer beacon, every lazy-in-view decoy requested and the trap left
/// alone, and no mutually exclusive beacons.
pub(crate) fn decoys_rendered(hp: &crate::honeypot::HpSummary, ua: Option<&str>) -> bool {
    hp.loaded > 0
        && hp.css_pointer.is_some()
        && hp.in_view
        && !(hp.trap && native_lazy_loading(ua))
        && !hp.css_conflict
}

/// A browser view naming another OS than the header User-Agent: the same lie
/// a TCP OS mismatch shows. navigator.platform, UA-CH and the GPU against the
/// claimed platform (`consistency.platform`), the fonts of the UA's OS
/// missing, navigator.userAgent, and a worker's navigator when it names
/// another OS. A GREASE brand Chromium cannot write is the same rewrite: UA
/// switchers (Random User-Agent) write `sec-ch-ua` with the User-Agent.
fn tells_the_header_os_lie(hit: &Hit, client: Option<&ClientSignals>, ua_family: &str) -> bool {
    let other_os = |v: &str| !v.is_empty() && !platform_compatible(platform_family(v), ua_family);
    hit.reasons.iter().all(|r| match detection_signal(r).code {
        "consistency.platform" | "consistency.os_fonts" => true,
        "consistency.device_reference" => !crate::device_ref::may_be_rosetta(r),
        "consistency.client_hints" => r == GREASE_BRAND_REASON,
        "consistency.user_agent" => client.and_then(|c| c.ua.as_deref()).is_some_and(other_os),
        "consistency.navigator_override" => {
            r.starts_with("Page navigator differs from a worker's")
                && client.is_some_and(|c| worker_names_another_os(c, ua_family))
        }
        _ => false,
    })
}

/// A worker's UA or platform, or the shared one's UA, naming another OS than
/// `ua_family` (the header User-Agent's).
fn worker_names_another_os(c: &ClientSignals, ua_family: &str) -> bool {
    let other_os = |v: &str| !v.is_empty() && !platform_compatible(platform_family(v), ua_family);
    let other_nav =
        |v: &str| !v.is_empty() && !nav_platform_compatible(platform_family(v), ua_family);
    let x = &c.contexts;
    let shared = x.shared.as_ref().map_or("", |w| &w.ua);
    overridden_os(ua_family, shared).is_some()
        || (x.worker.as_ref()).is_some_and(|w| other_os(&w.ua) || other_nav(&w.platform))
}

/// What a relay finding saw: the SYN's OS family against the UA's, and any
/// extra IP headers that SYN carried.
fn relay_fact(server: &ServerSignals) -> String {
    relay_fact_of(
        &server.final_label,
        &server.p0f_label,
        server.user_agent.as_deref(),
        server.syn_ip_anomaly,
    )
}

/// [`relay_fact`] of a SYN's label as `web_service::verdict_inputs` read it
/// (`final_label`) and as the sniffer gave it (`p0f_label`). v21 asks it too.
pub(crate) fn relay_fact_of(
    final_label: &str,
    p0f_label: &str,
    user_agent: Option<&str>,
    syn_ip_anomaly: Option<&str>,
) -> String {
    let syn = if final_label == "SPARSE_SYN" {
        "scanner-shaped SYN".to_string()
    } else {
        let stack = [
            ("UNIX_", "a Linux"),
            ("WINDOWS_", "a Windows"),
            ("DARWIN_", "an Apple"),
        ]
        .into_iter()
        .find_map(|(prefix, os)| p0f_label.starts_with(prefix).then_some(os))
        .unwrap_or("another OS's");
        let ua = crate::web_service::ua_os_name(user_agent).unwrap_or("another OS");
        format!("SYN from {stack} stack, User-Agent says {ua}")
    };
    match syn_ip_anomaly {
        Some(ip) => format!("{syn}; {ip}"),
        None => syn,
    }
}

/// The relay finding of a page that rendered and agrees with itself
/// (`network.tcp_relay`), naming what [`relay_fact`] saw.
pub(crate) fn relay_reason(fact: &str) -> String {
    format!(
        "Relay between the browser and us: the page rendered and the browser agrees with itself, but another machine opened the TCP connection ({fact})"
    )
}

/// Coverage of independent observation families, shared by both scorers. A
/// clean answer under capture loss (`degraded_clean`) is at most "low": the
/// families that are missing may have been dropped packets.
pub(crate) fn evidence_confidence(families: usize, degraded_clean: bool) -> &'static str {
    match families {
        0 | 1 => "insufficient",
        2 => "low",
        _ if degraded_clean => "low",
        3 => "medium",
        _ => "high",
    }
}

/// Automation points a modality needs before it counts as the second,
/// independent source a block requires (see `merge`, and v21's
/// review_block in `fp_v21::score`).
pub(crate) const CORROBORATION_FLOOR: u32 = 10;

pub(crate) fn action_for(score: u32) -> &'static str {
    match score {
        0..=25 => "clean",
        26..=50 => "observe",
        51..=75 => "challenge",
        _ => "block",
    }
}

/// Both scorers' actions on the homepage's one scale (the probe's
/// `ACTION_RANK`); anything else ranks as challenge, as `actionRank` does.
pub(crate) fn action_rank(action: &str) -> u8 {
    match action {
        "clean" | "allow" => 0,
        "observe" | "allow_log" => 1,
        "block" | "review_block" => 3,
        _ => 2,
    }
}

// ---- small consistency helpers ----

/// Normalize an OS/platform label. Mobile families must be checked before the
/// generic Linux/Mac substrings: Android UAs contain "Linux", and iOS UAs often
/// contain "Mac OS X". KaiOS ("KAIOS/2.5") comes before iOS, whose "ios" it
/// contains; "cros " keeps its space, or "Microsoft" reads as Chrome OS;
/// "darwin" (CFNetwork apps) is Apple; and Windows goes by its own tokens, as
/// a bare "win" also sits inside "Darwin" and app names.
fn platform_family(value: &str) -> &'static str {
    let value = value.to_ascii_lowercase();
    if value.contains("kaios") {
        "linux"
    } else if value.contains("android") {
        "android"
    } else if value.contains("iphone")
        || value.contains("ipad")
        || value.contains("ipod")
        || value.contains("ios")
    {
        "ios"
    } else if value.contains("cros ") || value.contains("chrome os") {
        "chromeos"
    } else if value.contains("darwin") {
        "mac"
    } else if value.contains("windows") || value.contains("win32") || value.contains("win64") {
        "win"
    } else if value.contains("mac") {
        "mac"
    } else if value.contains("linux") || value.contains("x11") {
        "linux"
    } else {
        "other"
    }
}

/// navigator.platform or a UA-CH platform as a finding quotes it: ASCII
/// letters, digits, space, '.', '_' and '-', anything else as '?', at most 32
/// chars. Every real value passes unchanged.
fn shown_platform(value: &str) -> String {
    value
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn ua_platform_family(ua: &str) -> &'static str {
    platform_family(ua)
}

fn platform_compatible(a: &str, b: &str) -> bool {
    a == "other"
        || b == "other"
        || a == b
        // Android's navigator.platform is commonly "Linux armv8l".
        || matches!((a, b), ("android", "linux") | ("linux", "android"))
        // iPadOS desktop mode intentionally exposes MacIntel/Macintosh.
        || matches!((a, b), ("ios", "mac") | ("mac", "ios"))
}

/// `platform_compatible` for a navigator.platform family against another
/// view. ChromeOS's navigator.platform is uname's "Linux <arch>" while its UA
/// ("CrOS") and UA-CH ("Chrome OS") name ChromeOS; a UA-CH or UA saying Linux
/// under a CrOS UA stays a conflict.
fn nav_platform_compatible(nav: &str, other: &str) -> bool {
    platform_compatible(nav, other) || (nav == "linux" && other == "chromeos")
}

/// Loose match between `navigator.platform` and the UA-CH platform string.
fn platform_matches(nav_platform: &str, ua_ch: &str) -> bool {
    nav_platform_compatible(platform_family(nav_platform), platform_family(ua_ch))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`tls_penalty`] on the hello `merge` judges.
    fn grease_rule(s: &ServerSignals) -> (u32, &'static str) {
        let ua = s.user_agent.as_deref().unwrap_or("");
        tcp_hello(s).map_or((0, ""), |h| tls_penalty(ua, s.expected_h3, &h))
    }

    /// [`tls_version_penalty`] on the hello `merge` judges.
    fn version_rule(s: &ServerSignals) -> (u32, &'static str) {
        let ua = s.user_agent.as_deref().unwrap_or("");
        tcp_hello(s).map_or((0, ""), |h| tls_version_penalty(ua, s.expected_h3, &h))
    }

    #[test]
    fn long_client_text_is_cut_before_findings_quote_it() {
        let long = "ä".repeat(30_000);
        let body = serde_json::json!({
            "js": { "webdriver": false, "automation_props": vec![long.clone(); 2] },
            "webgl": { "present": true, "renderer": long },
        });
        let c = ClientSignals::read(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(c.webgl.renderer.len(), MAX_CLIENT_TEXT);
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                  (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let found = client_findings(&c, &server("WINDOWS_OK", ua));
        let reasons: Vec<_> = found.iter().flat_map(|(_, r)| r).collect();
        assert!(reasons.iter().any(|r| r.starts_with("Automation driver")));
        assert!(reasons.iter().all(|r| r.len() <= MAX_REASON));
        assert!(ClientSignals::read(b"{\"js\":").is_none());
    }

    #[test]
    fn contextual_site_risk_preserves_endpoints_and_orders_sensitive_targets() {
        assert_eq!(
            contextual_site_risk(0, 0),
            SiteRisk {
                usual: 0,
                government: 0,
                financial: 0,
            }
        );
        assert_eq!(
            contextual_site_risk(100, 0),
            SiteRisk {
                usual: 100,
                government: 100,
                financial: 100,
            }
        );
        assert_eq!(
            contextual_site_risk(50, 0),
            SiteRisk {
                usual: 50,
                government: 59,
                financial: 65,
            }
        );

        let mut previous = contextual_site_risk(0, 0);
        for score in 1..=100 {
            let current = contextual_site_risk(score, 0);
            assert!(current.usual >= previous.usual);
            assert!(current.government >= previous.government);
            assert!(current.financial >= previous.financial);
            assert!(current.usual <= current.government);
            assert!(current.government <= current.financial);
            previous = current;
        }
    }

    fn server(label: &str, ua: &str) -> ServerSignals {
        let (base, reason, fin) = crate::web_service::verdict_inputs(label, Some(ua));
        ServerSignals {
            ip: "203.0.113.10".into(),
            protocol: "h2",
            user_agent: Some(ua.into()),
            p0f_label: label.into(),
            base_score: base,
            base_reason: reason.into(),
            final_label: fin.into(),
            rtt_ms: Some(12.0),
            geo_cc: Some("DE".into()),
            geo_rtt_region: None,
            geo_delta: 0,
            geo_reason: String::new(),
            ws_rtt_ms: None,
            ws_rtt_samples: 0,
            ws_rtt_connections: 0,
            ws_rtt_valid: false,
            ws_tcp_rtt_ms: None,
            ws_tcp_pair_ms: None,
            ws_setup_ms: None,
            ws_stack_rtt_ms: None,
            ws_net_rtt_ms: None,
            ws_pair_gap_ms: None,
            ws_pair_ratio: None,
            ws_stack_excess_ms: None,
            ws_ping: "-",
            ws_pong_late: None,
            icmp_rtt_ms: None,
            icmp: "-",
            relay_leg: None,
            ws_rtt_lagged: false,
            ws_rtt_lag_ms: 0.0,
            ws_setup_lag_ms: 0.0,
            quic_rtt_ms: None,
            hello_gap_ms: None,
            tls_hidden_rtt_ms: None,
            ws_hello_gap_ms: None,
            ws_tls_hidden_rtt_ms: None,
            tls_relay_own: "-",
            tls_relay_page: "-",
            ws_tcp_window: false,
            mss: Some(1460),
            mtu: Some(1500),
            mtu_reduced: false,
            tcp_sig: Some("64:65535:7:MNWNNTS:1".into()),
            syn_ip: None,
            syn_ip_anomaly: None,
            syn_fragmented: false,
            http_fp: "deadbeef".into(),
            // Chrome 155 headless shell / Edge 156 / Brave, fresh; curl_cffi chrome identical.
            ja4: Some("t13d1516h2_8daaf6152771_806a8c22fdea".into()),
            tls_grease: Some(true), // a real browser ClientHello carries GREASE
            tls_alpn: vec!["h2".into(), "http/1.1".into()],
            tls_semantic_issues: 0,
            tls_client_hello_bytes: Some(512),
            quic_version: None,
            quic_initial_valid: None,
            quic_pn_zero: None,
            tls_marks: Some(crate::tls_fp::MARK_ALPS_NEW | crate::tls_fp::MARK_CC_BROTLI),
            tls_legacy_suites: 0,
            tls_non_chromium_suites: false,
            sibling_hello: None,
            quic_tp: None,
            quic_stack: None,
            quic_ext_sorted: None,
            asn: Some(3320), // residential ISP
            asn_org: Some("Deutsche Telekom AG".into()),
            datacenter: false,
            datacenter_by_name_only: false,
            asn_unlisted: false,
            rdns: None,
            asn_prefix_len: None,
            hops: Some(14), // typical residential distance
            fp_exact: true,
            rtt_exact: true,
            ja4_exact: true,
            dns_leak: false,
            dns_resolver_cc: None,
            dns_resolver_hosting: false,
            req_count_10s: 0,
            req_count_60s: 0,
            cadence_cv: None,
            cadence_mad_ratio: None,
            cadence_autocorr: None,
            mean_gap_ms: 0.0,
            behavior_span_secs: 0.0,
            behavior_samples: 0,
            expected_h3: ua_expects_h3(Some(ua)),
            h3_enforced: true,
            h3_seen: true,
            honeypot_loaded: 5,
            honeypot_total: 5,
            honeypot_trap: false,
            honeypot_in_view: true,
            honeypot_css_conflict: false,
            honeypot_css_conflict_unlabelled: false,
            css_pointer: Some("fine".into()),
            css_small_screen: Some(false),
            honeypot_order: String::new(),
            honeypot_verdicts: 0,
            h2: None,
            h3: None,
            udp_egress: None,
            udp_egress_same_network: false,
            udp_egress_cc: None,
            udp_egress_v6: None,
            udp_egress_v6_cc: None,
            udp_egress_v6_asn: None,
            udp_egress_v6_org: None,
            udp_egress_v6_hosting: false,
            udp_egress_v6_by_name_only: false,
            proxy_headers: Vec::new(),
            proxy_private_client: false,
            tcp_clock_hz: None,
            ws_tcp_clock_hz: None,
            ws_tcp_clock_mixed: false,
            tcp_clock_class: "-",
            rtt_budget: None,
            fetch_metadata_missing: false,
            fetch_metadata_conflict: None,
            page_then_me: None,
            ua_ch_platform_mismatch: false,
            client_hints: None,
            ch_chromium_major: None,
            accept_language: Some("en".into()),
            accept_language_absent: false,
            chrome_brand: false,
            sni_host: None,
            json_content_type_invalid: false,
            capture_degraded: false,
        }
    }

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36";

    #[test]
    fn tls_marks_are_reported_and_unscored() {
        // Under a Chromium UA; a Firefox UA's are judged.
        let s = server("WINDOWS_OK", CHROME);
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"tls_marks\":34"), "{json}");
        let none = ServerSignals {
            tls_marks: None,
            ..s.clone()
        };
        let all = ServerSignals {
            tls_marks: Some(u8::MAX),
            ..s.clone()
        };
        let base = merge(s, None, false);
        for other in [none, all] {
            let v = merge(other, None, false);
            assert_eq!((v.score, v.action), (base.score, base.action));
            assert_eq!(v.signals.len(), base.signals.len());
        }
    }

    #[test]
    fn syn_ip_layer_is_reported_and_unscored() {
        use crate::p0f_fp::{IpLayer, SynEcn};
        let s = server("WINDOWS_OK", CHROME);
        let translated = ServerSignals {
            // A NAT64 translator's DF-clear, ID-0 SYN asking for Accurate ECN.
            syn_ip: Some(IpLayer {
                df: Some(false),
                id_zero: Some(true),
                ip_ecn: 3,
                tcp_ecn: SynEcn::Accurate,
            }),
            ..s.clone()
        };
        let json = serde_json::to_value(&translated).unwrap();
        assert_eq!(
            json["syn_ip"],
            serde_json::json!({"df": false, "id_zero": true, "ip_ecn": 3, "tcp_ecn": "accurate"})
        );
        let base = merge(s, None, false);
        let v = merge(translated, None, false);
        assert_eq!((v.score, v.action), (base.score, base.action));
        assert_eq!(v.anonymity, base.anonymity);
        assert_eq!(v.signals.len(), base.signals.len());
    }

    #[test]
    fn a_syn_in_ip_fragments_is_an_automation_finding() {
        use crate::p0f_fp::{FRAGMENTED_SYN, IpExt, V6_DEST, ip_layer_anomaly};
        const LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let signal = detection_signal(FRAGMENTED_SYN);
        assert_eq!(signal.code, "network.stack_anomaly");
        assert_eq!(signal.axis, Axis::Automation);
        // No earlier branch's keyword can claim it.
        let lower = FRAGMENTED_SYN.to_ascii_lowercase();
        for key in [
            "tunnel",
            "proxy",
            "vpn",
            "rtt",
            "geo",
            "tls",
            "mtu",
            "scanner",
            "crafted syn",
            "stack differs",
            "tcp timestamp",
        ] {
            assert!(!lower.contains(key), "{key}");
        }
        let fragmented = |label: &str, ua: &str| ServerSignals {
            syn_fragmented: true,
            ..server(label, ua)
        };
        let v = merge(fragmented("UNIX_OK", LINUX), None, true);
        assert_eq!(codes_of(&v), ["network.stack_anomaly"], "{:?}", v.reasons);
        assert_eq!((v.score, v.action), (40, "observe"));
        // Never decisive: beside an OS mismatch, one modality, so no block.
        let v = merge(fragmented("UNIX_OK", CHROME), None, true);
        assert_eq!((v.score, v.action, v.gated), (100, "challenge", true));
        // A crafted-SYN label counts it already.
        for label in ["BOT_SCANNER", "SPARSE_SYN"] {
            let v = merge(fragmented(label, LINUX), None, true);
            assert!(
                !codes_of(&v).contains(&"network.stack_anomaly"),
                "{label}: {:?}",
                v.reasons
            );
        }
        // A page that rendered does not fold it into interception, and it keeps
        // another transport mismatch from folding: on-device TLS inspection
        // behind a router that fragments SYNs is challenged.
        let rendered = consistent_client("Linux x86_64", "Linux", LINUX, WebGl::default());
        let v = merge(fragmented("UNIX_OK", LINUX), Some(&rendered), true);
        assert_eq!(codes_of(&v), ["network.stack_anomaly"], "{:?}", v.reasons);
        let v = merge(
            ServerSignals {
                tls_grease: Some(false),
                ..fragmented("UNIX_OK", LINUX)
            },
            Some(&rendered),
            true,
        );
        let codes = codes_of(&v);
        assert!(codes.contains(&"network.stack_anomaly"), "{codes:?}");
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
        assert_eq!(v.action, "challenge");
        // Extra IP headers beside it: one IP-layer finding.
        let v = merge(
            ServerSignals {
                syn_ip_anomaly: ip_layer_anomaly(&IpExt {
                    v6_ext: V6_DEST,
                    v4_opts: 0,
                }),
                ..fragmented("UNIX_OK", LINUX)
            },
            None,
            true,
        );
        assert_eq!(v.reasons, [FRAGMENTED_SYN]);
    }

    #[test]
    fn extra_ip_headers_on_the_syn_are_a_transport_finding() {
        use crate::p0f_fp::{IpExt, V4_OPTIONS, V6_DEST, ip_layer_anomaly};
        const LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let reasons = [
            ip_layer_anomaly(&IpExt {
                v6_ext: V6_DEST,
                v4_opts: 0,
            })
            .unwrap(),
            ip_layer_anomaly(&IpExt {
                v6_ext: 0,
                v4_opts: V4_OPTIONS,
            })
            .unwrap(),
        ];
        for reason in reasons {
            let signal = detection_signal(reason);
            assert_eq!(signal.code, "network.stack_anomaly", "{reason}");
            assert_eq!(signal.axis, Axis::Automation);
        }
        let with = |label: &str| ServerSignals {
            syn_ip_anomaly: Some(reasons[0]),
            ..server(label, LINUX)
        };
        let v = merge(with("UNIX_OK"), None, true);
        assert_eq!(codes_of(&v), ["network.stack_anomaly"], "{:?}", v.reasons);
        assert_eq!((v.score, v.action), (40, "observe"));
        // Crafted already: the decisive scanner finding says it all.
        let v = merge(with("BOT_SCANNER"), None, true);
        assert!(
            !codes_of(&v).contains(&"network.stack_anomaly"),
            "{:?}",
            v.reasons
        );
        assert!(codes_of(&v).contains(&"network.scanner"));
        // Beside a scanner-shaped SYN both stay transport findings.
        let v = merge(with("SPARSE_SYN"), None, true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"network.stack_anomaly"), "{codes:?}");
        assert!(codes.contains(&"network.scanner"), "{codes:?}");
        // A page that rendered, with a worker that agrees: a filter on the
        // path, not TLS interception (no TLS was touched); beside a
        // scanner-shaped SYN, the relay that sent it.
        let rendered = consistent_client("Linux x86_64", "Linux", LINUX, WebGl::default());
        for (label, code, flag) in [
            ("UNIX_OK", "network.interception", "proxy"),
            ("SPARSE_SYN", "network.tcp_relay", "relay"),
        ] {
            let v = merge(with(label), Some(&rendered), true);
            assert_eq!(codes_of(&v), [code], "{:?}", v.reasons);
            assert_eq!((v.score, v.anonymity), (1, 10), "{:?}", v.reasons);
            assert_eq!(v.anonymity_flags, [flag], "{:?}", v.reasons);
            assert!(v.reasons[0].contains(reasons[0]), "{:?}", v.reasons);
        }
        // With a foreign ClientHello beside it, it is TLS interception.
        let v = merge(
            ServerSignals {
                tls_grease: Some(false),
                ..with("UNIX_OK")
            },
            Some(&rendered),
            true,
        );
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert_eq!(v.anonymity_flags, ["TLS interception"]);
        assert!(v.reasons[0].contains(reasons[0]), "{:?}", v.reasons);
    }

    #[test]
    fn clean_desktop_scores_low() {
        let s = server("WINDOWS_OK", CHROME);
        let v = merge(s, None, false);
        assert!(v.score <= 25, "score {}", v.score);
        assert_eq!(v.action, "clean");
    }

    #[test]
    fn app_rtt_gap_requires_rtt_exact() {
        // Exact SYN fingerprint but the RTT lookup fell back (completing ACK
        // missed): `rtt_ms` is a NAT-neighbour's, so the app-vs-TCP gap must NOT
        // fire — gating on fp_exact alone would have. geo_cc=None isolates the gap
        // branch from the geo-floor fallback.
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = None;
        s.geo_delta = 0;
        s.rtt_ms = Some(2.0); // a neighbour's tiny handshake RTT
        s.fp_exact = true;
        s.rtt_exact = false; // the value is a fallback
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(150.0);
        let v = merge(s, None, false);
        assert!(
            !v.reasons.iter().any(|r| r.contains("app-RTT")),
            "NAT-neighbour RTT must not fabricate an app-RTT gap: {:?}",
            v.reasons
        );
        assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
        assert_eq!(v.server.relay_leg, None);
    }

    #[test]
    fn app_rtt_gap_fires_on_exact_rtt() {
        // This connection's own tiny handshake RTT (TCP terminated near the
        // server) + a large app RTT (real client far behind it) = terminating proxy.
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = None;
        s.geo_delta = 0;
        s.rtt_ms = Some(2.0);
        s.fp_exact = true;
        s.rtt_exact = true;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(150.0);
        let v = merge(s, None, false);
        assert!(
            v.reasons.iter().any(|r| r.contains("terminating proxy")),
            "exact tiny TCP RTT + large app RTT should flag a terminating proxy: {:?}",
            v.reasons
        );
        assert_eq!(codes_of(&v), ["network.relay_leg"]);
    }

    #[test]
    fn sparse_capture_is_reported_as_insufficient_not_confident_clean() {
        let mut s = server("UNKNOWN", CHROME);
        s.fp_exact = false;
        s.rtt_exact = false;
        s.rtt_ms = None;
        s.ws_rtt_valid = false;
        s.ja4_exact = false;
        s.ja4 = None;
        s.geo_cc = None;
        let v = merge(s, None, false);
        assert!(v.insufficient_evidence);
        assert_eq!(v.evidence_confidence, "insufficient");
        assert!(v.evidence_families.is_empty());
    }

    #[test]
    fn capture_loss_lowers_a_clean_verdicts_confidence_only() {
        let full = |degraded: bool, label: &str| {
            let mut s = server(label, CHROME);
            s.rtt_exact = !degraded;
            s.ja4_exact = true;
            s.capture_degraded = degraded;
            merge(s, None, false)
        };
        let healthy = full(false, "WINDOWS_OK");
        assert_eq!(healthy.action, "clean");
        assert_eq!(healthy.evidence_confidence, "high");
        let degraded = full(true, "WINDOWS_OK");
        assert_eq!(degraded.evidence_confidence, "low");
        assert_eq!(
            degraded.score, healthy.score,
            "capture loss never adds points"
        );
        // A finding is not made less certain by packets the capture missed.
        let flagged = |degraded| {
            let mut s = server("BOT_SCANNER", CHROME);
            (s.rtt_exact, s.ja4_exact, s.capture_degraded) = (false, true, degraded);
            merge(s, None, false).evidence_confidence
        };
        assert_eq!(flagged(true), flagged(false));
        // Nothing of this visit's is missing: forged fragments cannot degrade it.
        let mut seen = server("WINDOWS_OK", CHROME);
        (seen.rtt_exact, seen.ja4_exact, seen.capture_degraded) = (true, true, true);
        assert_eq!(merge(seen, None, false).evidence_confidence, "high");
    }

    #[test]
    fn agreed_h2_then_http11_is_a_borrowed_client_hello() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.ja4_exact = true;
        s.protocol = "h1";
        s.tls_alpn = vec!["h2".into(), "http/1.1".into()];
        let (delta, reason) = tls_semantic_penalty(&s);
        assert_eq!(delta, 35);
        assert!(reason.contains("then spoke HTTP/1.1"));
        // A client that offered only HTTP/1.1, or a NAT neighbour's fallback
        // ClientHello, is no finding.
        s.tls_alpn = vec!["http/1.1".into()];
        assert_eq!(tls_semantic_penalty(&s).0, 0);
        s.tls_alpn = vec!["h2".into(), "http/1.1".into()];
        s.ja4_exact = false;
        assert_eq!(tls_semantic_penalty(&s).0, 0);
    }

    #[test]
    fn impossible_same_flow_alpn_is_strong_without_a_catalogue() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h2";
        s.tls_alpn = vec!["http/1.1".into()];
        let (delta, reason) = tls_semantic_penalty(&s);
        assert_eq!(delta, 35);
        assert!(reason.contains("absent"));
    }

    #[test]
    fn key_share_order_and_size_are_a_stack_part_not_a_semantic_issue() {
        use crate::tls_fp::{
            ISSUE_KEY_SHARE_INVALID, ISSUE_KEY_SHARE_LENGTH, ISSUE_KEY_SHARE_ORDER,
        };
        let mut s = server("WINDOWS_OK", CHROME);
        for bit in [ISSUE_KEY_SHARE_ORDER, ISSUE_KEY_SHARE_LENGTH] {
            s.tls_semantic_issues = bit;
            s.ja4_exact = true;
            let (delta, reason) = key_share_penalty(&s);
            assert_eq!(delta, 30, "{bit:#04x}");
            assert_eq!(detection_signal(reason).code, "protocol.tls_fingerprint");
            assert_eq!(tls_semantic_penalty(&s).0, 0, "{bit:#04x}");
            // A per-IP fallback hello may be a NAT neighbour's.
            s.ja4_exact = false;
            assert_eq!(key_share_penalty(&s).0, 0, "{bit:#04x}");
        }
        s.ja4_exact = true;
        s.tls_semantic_issues = ISSUE_KEY_SHARE_INVALID;
        assert_eq!(tls_semantic_penalty(&s).0, 30);
        assert_eq!(key_share_penalty(&s).0, 0);
        // Order wins the reason; an unoffered group beside it keeps the
        // semantic rule, which takes precedence over the whole stack.
        s.tls_semantic_issues = ISSUE_KEY_SHARE_ORDER | ISSUE_KEY_SHARE_LENGTH;
        assert!(key_share_penalty(&s).1.contains("order"));
        s.tls_semantic_issues |= ISSUE_KEY_SHARE_INVALID;
        let v = merge(s, None, false);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert!(v.reasons.iter().all(|r| !r.contains("key shares out of")));

        // Alone, without a page report: one stack finding.
        let mut s = server("WINDOWS_OK", CHROME);
        s.tls_semantic_issues = ISSUE_KEY_SHARE_ORDER;
        let v = merge(s, None, false);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["protocol.tls_fingerprint"]);
    }

    #[test]
    fn key_share_part_beside_the_quic_parts_stays_automation() {
        // Over h3 the key-share part joins the QUIC parts in one stack
        // finding. Its "QUIC" must not route that finding to protocol.http3
        // (anonymity, "no QUIC"): 30 points of automation would become 1.
        use crate::tls_fp::{ISSUE_KEY_SHARE_LENGTH, ISSUE_KEY_SHARE_ORDER};
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.ja4 = Some("q13d0310h3_55b375c5d22e_x".into());
        s.tls_alpn = vec!["h3".into()];
        s.quic_stack = Some((
            30,
            "QUIC transport parameters are not Chromium's (no GREASE parameter)".into(),
        ));
        for bit in [ISSUE_KEY_SHARE_ORDER, ISSUE_KEY_SHARE_LENGTH] {
            s.tls_semantic_issues = bit;
            for enforce_h3 in [false, true] {
                let v = merge(s.clone(), None, enforce_h3);
                assert_eq!(v.score, 30, "{:?}", v.reasons);
                // A tie keeps the QUIC part's documented code.
                assert_eq!(codes_of(&v), ["protocol.quic_fingerprint"]);
                assert!(v.anonymity_flags.is_empty(), "{:?}", v.anonymity_flags);
            }
        }
        // Led by the key-share part, a joined finding is still TLS.
        let joined = "TLS key shares out of supported_groups order (an RFC 8446 MUST; not a browser's TLS stack); QUIC transport parameters are not Chromium's (no GREASE parameter)";
        let sig = detection_signal(joined);
        assert_eq!(
            (sig.code, sig.axis),
            ("protocol.tls_fingerprint", Axis::Automation)
        );
        // Beside a differing HTTP/3 preface it is that finding, as documented.
        s.quic_stack = None;
        s.h3 = Some(crate::h3_tap::tests::print("curl8.14"));
        let v = merge(s, None, true);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["protocol.h3_fingerprint"]);
    }

    /// The hidden leg beside a geo-RTT finding: only when every `/ws`
    /// connection's app RTT is bounded by its own pings. Max within the Rtt
    /// group: the anonymity the larger of the two, the automation axis
    /// untouched.
    #[test]
    fn a_relay_leg_beside_geo_rtt() {
        // A below-floor handshake RTT already scored via the passive geo
        // penalty; without pongs the app RTT adds nothing (anonymity 40, the
        // geo reason alone).
        let au = |stack: Option<f64>, ping: &'static str| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some("AU".into());
            s.geo_delta = 40;
            s.geo_reason = "RTT impossibly low for geo (proxy/VPN)".into();
            s.rtt_ms = Some(2.0);
            s.rtt_exact = true;
            s.ws_rtt_valid = true;
            s.ws_rtt_ms = Some(150.0);
            s.ws_stack_rtt_ms = stack;
            s.ws_net_rtt_ms = stack.map(|_| 150.0);
            s.ws_ping = ping;
            s
        };
        let v = merge(au(None, "nopong"), None, false);
        assert_eq!(v.reasons, ["RTT impossibly low for geo (proxy/VPN)"]);
        assert_eq!((v.anonymity, v.server.relay_leg), (40, None));
        let mut invalid = au(None, "-");
        invalid.ws_rtt_valid = false;
        let without = merge(invalid, None, false);
        let v = merge(au(Some(140.0), "relay"), None, false);
        assert_eq!(codes_of(&v), ["network.geo_rtt", "network.relay_leg"]);
        assert_eq!(
            v.server.relay_leg,
            Some(crate::geo_rtt::RelayLeg {
                leg: "120-250",
                ping: true
            })
        );
        assert_eq!(v.anonymity, 40, "{:?}", v.reasons);
        assert_eq!(
            (v.score, v.action, &v.modalities, v.gated),
            (
                without.score,
                without.action,
                &without.modalities,
                without.gated
            )
        );

        // The page load's own /ws handshakes (8 ms) below Germany's floor,
        // a 180 ms round trip bounded by 170 ms pings: the 40 geo finding
        // and the 35 tier, anonymity the larger.
        let ws8 = |stack: Option<f64>, ping: &'static str| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_rtt_ms = Some(180.0);
            s.ws_tcp_rtt_ms = Some(8.0);
            s.ws_stack_rtt_ms = stack;
            s.ws_net_rtt_ms = Some(180.0);
            s.ws_ping = ping;
            s
        };
        let before = merge(ws8(None, "-"), None, false);
        assert_eq!(
            before.reasons,
            ["WebSocket TCP RTT impossibly low for geo (proxy/VPN)"]
        );
        let v = merge(ws8(Some(170.0), "relay_far"), None, false);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("WebSocket TCP RTT") && r.contains("proxy/VPN")),
            "{:?}",
            v.reasons
        );
        assert_eq!(codes_of(&v), ["network.geo_rtt", "network.relay_leg"]);
        assert_eq!(v.anonymity, before.anonymity.max(35));
        assert_eq!(v.anonymity, 40);
        assert_eq!(rtt_source(&v.reasons), "ws_median");
    }

    /// A renderer, server lag, unanswered pings or pongs that trail the replies
    /// beside a geo-RTT finding keep the suppression: the raw JS time may be
    /// the browser's. IN's ceiling is under the 65 ms handshakes, so geo 30.
    #[test]
    fn no_relay_leg_beside_geo_without_the_stack_bound() {
        let india = |ping: &'static str, stack: Option<f64>, net: f64, gap: f64| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some("IN".into());
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(65.0);
            s.ws_rtt_ms = Some(250.0);
            s.ws_net_rtt_ms = Some(net);
            s.ws_stack_rtt_ms = stack;
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(gap), Some(net / 65.0));
            s.ws_ping = ping;
            s
        };
        // The geo reason alone, for every one of them.
        let golden = ["WebSocket TCP RTT above allowed geo range (tunnel/detour likely)"];
        for ping in ["-", "lag", "nopong"] {
            let v = merge(india(ping, None, 250.0, 185.0), None, false);
            assert_eq!(v.reasons, golden, "{ping}");
            assert_eq!((v.anonymity, v.server.relay_leg), (30, None), "{ping}");
        }
        // The same renderer with pongs: the cap removes its time.
        let v = merge(india("near", Some(70.0), 80.0, 15.0), None, false);
        assert_eq!(v.reasons, golden);
        assert_eq!((v.anonymity, v.server.relay_leg), (30, None));
        // Every pong slower than its reply (`late`, a whole-browser stall): a
        // ping RTT on every connection, but the compared app RTT is the raw JS
        // time.
        let v = merge(india("late", Some(280.0), 250.0, 185.0), None, false);
        assert_eq!(v.reasons, golden);
        assert_eq!((v.anonymity, v.server.relay_leg), (30, None));
        // Nor does the 35 tier lift the anonymity over geo's 30.
        let mut stalled = india("late", Some(480.0), 450.0, 400.0);
        (stalled.ws_tcp_rtt_ms, stalled.ws_pair_ratio) = (Some(50.0), Some(9.0));
        let v = merge(stalled, None, false);
        assert_eq!(v.reasons, golden);
        assert_eq!((v.anonymity, v.server.relay_leg), (30, None));
    }

    /// A residential exit under a Calcutta clock: TCP 185.9 ms above Germany's
    /// ceiling, net app 451.6 ms, paired gap 256 ms.
    #[test]
    fn a_proxy_without_leaks_shows_by_its_relay_leg() {
        let visit = |ping: &'static str, stack: Option<f64>| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some("DE".into());
            s.rtt_exact = false;
            s.rtt_ms = None;
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(185.9);
            s.ws_rtt_ms = Some(479.5);
            s.ws_net_rtt_ms = Some(451.6);
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(256.0), Some(2.35));
            s.ws_setup_ms = Some(489.3);
            s.ws_stack_rtt_ms = stack;
            s.ws_ping = ping;
            s
        };
        let mut c = ClientSignals::default();
        c.locale.timezone = Some("Asia/Calcutta".into());
        c.locale.languages = vec!["en-US".into()];
        let nopong = merge(visit("nopong", None), Some(&c), false);
        assert_eq!(
            codes_of(&nopong),
            [
                "network.geo_rtt",
                "consistency.locale",
                "network.geo_rtt_timezone"
            ]
        );
        assert_eq!((nopong.anonymity, nopong.server.relay_leg), (52, None));
        let relay = merge(visit("relay", Some(441.6)), Some(&c), false);
        assert_eq!(
            relay.server.relay_leg,
            Some(crate::geo_rtt::RelayLeg {
                leg: "250-500",
                ping: true
            })
        );
        // The 15 tier, promoted by the app RTT's extremeness.
        let leg = relay
            .signals
            .iter()
            .find(|s| s.code == "network.relay_leg")
            .expect("relay leg");
        assert!(
            leg.message
                .ends_with("(relay/tunnel detour; the browser's own WebSocket pings show it too)")
        );
        assert!(relay_leg_finding(&relay.server, true, true).is_some_and(|f| f.0 == 30));
        assert!(relay_leg_finding(&relay.server, true, false).is_some_and(|f| f.0 == 15));
        assert_eq!(relay.anonymity, 52);
        assert_eq!((relay.score, relay.action), (nopong.score, nopong.action));
        assert!(relay.anonymity_flags.contains(&"relay"));
        assert!(!nopong.anonymity_flags.contains(&"relay"));
    }

    /// What the homepage's "Probably from" reads (`rtt_budget`): a client
    /// behind an Austrian VPN exit and the ladder behind it.
    #[test]
    fn the_rtt_budget_follows_this_clients_own_round_trips() {
        let visit = |cc: &str, tcp: Option<f64>, net: Option<f64>| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some(cc.into());
            // The per-IP fallback (a CGNAT neighbour's), never read.
            (s.rtt_exact, s.rtt_ms) = (false, Some(25.0));
            (s.ws_rtt_valid, s.ws_rtt_connections, s.ws_rtt_samples) = (true, 3, 18);
            (s.ws_tcp_rtt_ms, s.ws_net_rtt_ms, s.ws_rtt_ms) = (tcp, net, net);
            s
        };
        let budget = |s: ServerSignals| merge(s, None, false).server.rtt_budget;
        let vpn = budget(visit("AT", Some(173.0), Some(174.0))).unwrap();
        assert_eq!(
            (vpn.rtt_source, vpn.rtt_ms, vpn.budget_ms),
            ("app", 174.0, 72.7)
        );
        assert!(vpn.out_of_reach.contains(&"AE") && !vpn.out_of_reach.contains(&"CZ"));
        let capped = budget(visit("AT", Some(173.0), Some(150.0))).unwrap();
        assert_eq!((capped.rtt_source, capped.budget_ms), ("ws_tcp", 71.7));
        // A TCP-terminating relay hides its client's leg from the handshakes,
        // not from the pings.
        let relay = budget(visit("DE", Some(105.0), Some(300.0))).unwrap();
        assert_eq!((relay.rtt_source, relay.budget_ms), ("app", 215.0));
        assert!(!relay.out_of_reach.contains(&"AE"));
        // The connection's own exact handshake, then the judged QUIC RTT,
        // when longer than the app RTT.
        let mut own = visit("AT", None, Some(174.0));
        (own.rtt_exact, own.rtt_ms) = (true, Some(180.0));
        assert_eq!(budget(own).unwrap().rtt_source, "tcp");
        let mut quic = visit("AT", None, Some(174.0));
        (quic.protocol, quic.ws_tcp_window, quic.quic_rtt_ms) = ("h3", true, Some((180.0, 190.0)));
        assert_eq!(budget(quic).unwrap().rtt_source, "quic");
        // None without a valid app RTT: a UAE client behind a SOCKS proxy in
        // Austria whose /ws batch failed, where /me's exact handshake is the
        // proxy's own leg (143 ms, 33 past Austria's floor; the UAE needs 80).
        let mut proxied = visit("AT", Some(143.0), Some(150.0));
        (proxied.ws_rtt_valid, proxied.rtt_exact, proxied.rtt_ms) = (false, true, Some(143.0));
        assert_eq!(budget(proxied), None);
        // The per-IP fallback alone gives none, nor a round trip that
        // undercuts the country's floor (the exit is not where GeoIP says).
        let mut fallback = visit("AT", None, None);
        (fallback.protocol, fallback.ws_rtt_valid, fallback.rtt_ms) = ("h3", false, Some(173.0));
        assert_eq!(budget(fallback), None);
        assert_eq!(budget(visit("AU", Some(20.0), Some(22.0))), None);
        // Nor does the exit's own echo: a VPN's "virtual" UAE location served
        // from Singapore (55 ms) to a client in Tokyo (125 ms in all), whose
        // budget would put Japan out of reach. Austria's real leg keeps it.
        let mut virtual_exit = visit("AE", Some(125.0), Some(126.0));
        virtual_exit.icmp_rtt_ms = Some(55.0);
        assert_eq!(budget(virtual_exit), None);
        let mut echoed = visit("AT", Some(173.0), Some(174.0));
        echoed.icmp_rtt_ms = Some(143.5);
        assert_eq!(budget(echoed).unwrap().budget_ms, 72.7);
        // Shown on /me, beside the findings it leaves alone.
        let v = merge(visit("AT", Some(173.0), Some(174.0)), None, false);
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["server"]["rtt_budget"]["exit_floor_ms"], 110);
        assert!(v.reasons.iter().all(|r| !r.contains("budget")));
    }

    /// Without a geo finding the gap tiers over a trusted baseline are
    /// `network.relay_leg`'s, with 35 or 25 points of anonymity.
    #[test]
    fn relay_leg_takes_the_gap_tiers_code() {
        let exact = |app: f64, tcp: f64, cc: Option<&str>| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = cc.map(Into::into);
            s.rtt_ms = Some(tcp);
            s.rtt_exact = true;
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(app);
            s
        };
        let mut inflated = server("WINDOWS_OK", CHROME);
        inflated.geo_cc = None;
        inflated.rtt_exact = false;
        inflated.ws_rtt_valid = true;
        inflated.ws_rtt_samples = 18;
        inflated.ws_tcp_rtt_ms = Some(10.0);
        inflated.ws_rtt_ms = Some(180.0);
        inflated.ws_net_rtt_ms = Some(180.0);
        (inflated.ws_pair_gap_ms, inflated.ws_pair_ratio) = (Some(170.0), Some(18.0));
        for (name, s, anonymity, kind) in [
            (
                "terminating",
                exact(150.0, 2.0, None),
                35,
                "TCP-terminating proxy",
            ),
            (
                "near server",
                exact(200.0, 30.0, None),
                25,
                "proxy relay near server",
            ),
            (
                "near server DE",
                exact(200.0, 30.0, Some("DE")),
                25,
                "proxy relay near server",
            ),
            (
                "one inflated handshake",
                inflated,
                35,
                "TCP-terminating proxy",
            ),
        ] {
            let v = merge(s, None, false);
            assert_eq!(codes_of(&v), ["network.relay_leg"], "{name}");
            assert_eq!(v.anonymity, anonymity, "{name}");
            assert!(
                v.reasons[0].ends_with(&format!("({kind})")),
                "{name}: {:?}",
                v.reasons
            );
            assert_eq!(v.anonymity_flags, ["relay"], "{name}");
            assert_eq!(v.server.relay_leg.map(|l| l.leg), Some("120-250"), "{name}");
            assert_eq!(rtt_source(&v.reasons), "app", "{name}");
        }
        // The setup RTT on the TCP RTT: the excess came after the first frame,
        // a client-side stall. The dampened tiers stay `network.app_rtt`, no
        // hidden leg.
        for (s, anonymity) in [
            (exact(300.0, 30.0, None), 25),
            (exact(200.0, 30.0, None), 15),
        ] {
            let mut s = s;
            s.ws_setup_ms = Some(33.0);
            let v = merge(s, None, false);
            assert_eq!(codes_of(&v), ["network.app_rtt"], "{:?}", v.reasons);
            assert!(v.reasons[0].ends_with("(setup RTT uncorroborated)"));
            assert_eq!(v.anonymity, anonymity);
            assert_eq!(v.anonymity_flags, ["tunnel latency"]);
            assert_eq!(v.server.relay_leg, None);
        }
    }

    /// The ping class only says whether the leg is page-script time: the
    /// points, anonymity, score and action are the same whatever it is.
    #[test]
    fn relay_leg_scores_no_ping() {
        let gap = |ping: &'static str| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = None;
            s.rtt_exact = false;
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(30.0);
            s.ws_rtt_ms = Some(200.0);
            s.ws_net_rtt_ms = Some(200.0);
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(170.0), Some(6.6));
            s.ws_stack_rtt_ms = Some(195.0);
            s.ws_ping = ping;
            merge(s, Some(&real_browser_client()), true)
        };
        let relay = gap("relay");
        assert_eq!(relay.server.relay_leg.map(|l| l.ping), Some(true));
        for ping in ["relay_far", "nopong", "lag", "late", "nobase", "near", "-"] {
            let v = gap(ping);
            assert_eq!(
                v.server.relay_leg.map(|l| l.ping),
                Some(matches!(ping, "relay_far")),
                "{ping}"
            );
            assert_eq!(
                (
                    v.score,
                    v.action,
                    v.anonymity,
                    &v.anonymity_flags,
                    codes_of(&v)
                ),
                (
                    relay.score,
                    relay.action,
                    relay.anonymity,
                    &relay.anonymity_flags,
                    codes_of(&relay)
                ),
                "{ping}"
            );
            let reason = &v.reasons[0];
            assert_eq!(
                reason.ends_with("; the browser's own WebSocket pings show it too)"),
                ping == "relay_far",
                "{reason}"
            );
        }
    }

    #[test]
    fn relay_leg_stays_on_the_anonymity_axis() {
        let leg = "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by 120-250 ms (proxy relay near server)";
        let sig = detection_signal(leg);
        assert_eq!(
            (sig.code, sig.axis, group_of(sig.code)),
            ("network.relay_leg", Axis::Anonymity, Some(Group::Rtt))
        );
        assert_eq!(anonymity_flag(sig.code, leg), Some("relay"));
        assert!(!corroborates_reduced_mtu("network.relay_leg"));
        // Anchored: nothing after the prefix routes it elsewhere.
        let loaded = "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by 500+ ms (datacenter timezone proxy app-RTT tunnel setup RTT uncorroborated)";
        assert_eq!(detection_signal(loaded).code, "network.relay_leg");

        // A browser with an automation finding of its own, behind a relay
        // near the server, and with an MSS-only VPN label.
        for label in ["WINDOWS_OK", "WINDOWS_VPN"] {
            let with = |valid: bool| {
                let mut s = server(label, CHROME);
                s.geo_cc = None;
                s.rtt_exact = false;
                s.ws_rtt_valid = valid;
                s.ws_rtt_samples = 18;
                s.ws_tcp_rtt_ms = Some(30.0);
                s.ws_rtt_ms = Some(200.0);
                let mut c = real_browser_client();
                c.js.webdriver = true;
                merge(s, Some(&c), true)
            };
            let (v, without) = (with(true), with(false));
            assert!(
                has_code(&v, "network.relay_leg"),
                "{label}: {:?}",
                v.reasons
            );
            assert_eq!(
                (v.score, v.action, &v.modalities, v.gated),
                (
                    without.score,
                    without.action,
                    &without.modalities,
                    without.gated
                ),
                "{label}"
            );
            assert!(v.anonymity > without.anonymity, "{label}");
            assert_eq!(v.site_risk.usual, without.site_risk.usual, "{label}");
            assert_eq!(v.site_risk, contextual_site_risk(v.score, v.anonymity));
            // The clamped MSS waits for tunnel evidence a carrier does not
            // produce; an RTT finding is not that.
            assert!(
                !has_code(&v, "network.vpn_proxy") && !has_code(&v, "network.mtu"),
                "{label}: {:?}",
                v.reasons
            );
        }
    }

    /// The h3 per-IP baseline may be a NAT neighbour's: it never names a
    /// hidden leg, and its own moderate tiers stay `network.app_rtt`.
    #[test]
    fn relay_leg_needs_a_trusted_baseline() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.geo_cc = Some("AT".into());
        s.rtt_ms = Some(137.0);
        s.rtt_exact = false;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(284.0);
        s.ws_rtt_samples = 6;
        s.ws_setup_ms = Some(286.6);
        assert!(relay_leg_finding(&s, false, true).is_none());
        let v = merge(s.clone(), None, false);
        assert!(has_code(&v, "network.app_rtt"), "{:?}", v.reasons);
        assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
        assert_eq!(v.server.relay_leg, None);
        // The untrusted moderate tier, past no country allowance.
        s.geo_cc = None;
        let v = merge(s, None, false);
        assert!(
            v.reasons.iter().any(
                |r| r == "WebSocket app-RTT well above TCP handshake RTT (relay/tunnel detour)"
            ),
            "{:?}",
            v.reasons
        );
        assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
        assert_eq!(v.anonymity, 15);
    }

    #[test]
    fn rtt_source_names_relay_leg_as_app() {
        let leg = "Hidden network leg: the WebSocket round trip exceeds the TCP handshake by 250-500 ms (TCP-terminating proxy; the browser's own WebSocket pings show it too)";
        assert_eq!(rtt_source(&[leg.into()]), "app");
        // The geo finding before it names its own rung.
        let geo = "WebSocket TCP RTT above allowed geo range (tunnel/detour likely)";
        assert_eq!(rtt_source(&[geo.into(), leg.into()]), "ws_median");
    }

    /// relay_leg needs agreeing /ws handshakes or this connection's own
    /// (never over h3); the QUIC RTT is judged only without them.
    #[test]
    fn relay_leg_and_the_quic_rung_never_meet() {
        // Over h3 with no agreeing handshakes: the QUIC rung, and no hidden
        // leg over a tiny per-IP RTT either.
        let v = merge(
            nl_h3_without_ws_handshakes(Some((214.3, 216.0))),
            None,
            false,
        );
        assert_eq!(rtt_source(&v.reasons), "quic");
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.rtt_ms = Some(10.0);
        s.ws_rtt_ms = Some(400.0);
        assert!(!s.rtt_exact && ws_tcp_agreed(&s).is_none());
        let v = merge(s, None, false);
        assert_eq!(v.server.relay_leg, None, "{:?}", v.reasons);
        assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
        // Agreeing handshakes 10 ms (below NL's floor) and pings bounding
        // the round trip: the hidden leg beside geo, no QUIC rung.
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.ws_rtt_ms = Some(400.0);
        s.ws_tcp_rtt_ms = Some(10.0);
        (s.ws_stack_rtt_ms, s.ws_net_rtt_ms) = (Some(395.0), Some(400.0));
        s.ws_ping = "relay_far";
        let v = merge(s, None, false);
        assert!(has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
        assert!(
            !v.reasons.iter().any(|r| r.starts_with("QUIC ")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn app_rtt_country_allowance_fires_through_merge_on_a_vpn() {
        // End-to-end through merge(): a VPN exit near the server (passive TCP
        // handshake 138 ms, WS app RTT 283.5 ms over 6 samples) must get the
        // high country-allowance weight. geo_cc=DE with geo_delta=0 keeps the
        // passive geo penalty out of the way.
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = Some("DE".into());
        s.geo_delta = 0;
        s.rtt_ms = Some(138.0);
        s.rtt_exact = true;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(283.5);
        s.ws_rtt_samples = 6;
        s.ws_setup_ms = None;
        let v = merge(s, None, false);
        // The moderate gap tier (15) promoted by the app RTT past Germany's
        // allowance.
        assert_eq!(codes_of(&v), ["network.relay_leg"], "{:?}", v.reasons);
        assert_eq!(v.anonymity, crate::geo_rtt::HIGH_GEO_RTT_PENALTY);
        assert_eq!(
            v.server.relay_leg,
            Some(crate::geo_rtt::RelayLeg {
                leg: "120-250",
                ping: false
            })
        );
        assert_eq!(v.anonymity_flags, ["relay"]);
    }

    #[test]
    fn app_rtt_country_allowance_fires_over_h3_on_a_vpn() {
        // A browser that upgraded to HTTP/3, so this connection has NO exact
        // TCP RTT (`rtt_exact=false`) but the per-IP page-load handshake RTT
        // (137 ms) IS present. Over h3 that untrusted baseline is used, and the
        // high country APP allowance must surface (setup corroborates it).
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.geo_cc = Some("AT".into());
        s.geo_delta = 0;
        s.rtt_ms = Some(137.0); // per-IP fallback (this connection has no TCP of its own)
        s.rtt_exact = false;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(284.0);
        s.ws_rtt_samples = 6;
        s.ws_setup_ms = Some(286.6);
        let v = merge(s, None, false);
        assert!(
            v.reasons.iter().any(|r| r.contains("allowed geo range")),
            "h3 VPN double-hop (per-IP tcp 137 / app 284) should flag high APP RTT: {:?}",
            v.reasons
        );
    }

    #[test]
    fn app_rtt_h3_keeps_high_app_independent_of_neighbour_baseline() {
        // A shared-exit neighbour's 5 ms fallback cannot prove a gap, but APP 284 ms
        // remains this connection's own high measurement and setup corroborates it.
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.geo_cc = Some("AT".into());
        s.geo_delta = 0;
        s.rtt_ms = Some(5.0); // a neighbour's tiny handshake RTT on the shared exit
        s.rtt_exact = false;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(284.0);
        s.ws_rtt_samples = 6;
        s.ws_setup_ms = Some(286.0);
        let v = merge(s, None, false);
        assert!(
            v.reasons.iter().any(|r| r.contains("allowed geo range")),
            "high APP RTT must survive an untrusted h3 TCP baseline: {:?}",
            v.reasons
        );
    }

    #[test]
    fn tcp_batch_supersedes_noisy_me_handshake() {
        for protocol in ["h2", "h3"] {
            for median in [142.0, 147.0, 157.0] {
                let mut s = server("WINDOWS_OK", CHROME);
                s.protocol = protocol;
                s.tls_alpn = vec![protocol.into()];
                s.geo_cc = Some("CZ".into());
                s.rtt_exact = true;
                s.rtt_ms = Some(215.0);
                s.geo_delta = crate::geo_rtt::rtt_penalty("CZ", 215.0).0;
                s.geo_reason = "single TCP spike".into();
                s.ws_rtt_valid = true;
                s.ws_rtt_connections = 3;
                s.ws_rtt_samples = 18;
                s.ws_tcp_rtt_ms = Some(median);
                s.ws_rtt_ms = Some(154.0);
                s.ws_setup_ms = Some(160.0);
                assert!(!high_geo_rtt_detected(&s));
                let v = merge(s, None, false);
                assert_eq!(v.action, "clean", "{:?}", v.reasons);
                assert!(
                    !v.reasons
                        .iter()
                        .any(|r| r.contains("RTT") || r.contains("spike")),
                    "{:?}",
                    v.reasons
                );
            }
        }
    }

    #[test]
    fn setup_contradiction_is_not_promoted_back_to_high_geo_penalty() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = Some("CZ".into());
        s.ws_rtt_valid = true;
        s.ws_rtt_connections = 3;
        s.ws_rtt_samples = 18;
        s.ws_tcp_rtt_ms = Some(140.0);
        s.ws_rtt_ms = Some(284.0);
        s.ws_setup_ms = Some(145.0);
        assert!(!high_geo_rtt_detected(&s));
        let v = merge(s, None, false);
        assert_eq!(v.action, "clean", "{:?}", v.reasons);
        assert!(
            !v.reasons.iter().any(|r| r.contains("RTT")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn ws_tcp_ratio_tells_direct_cz_from_vpn_nl_and_al() {
        fn case(cc: &str, tcp: f64, app: f64, setup: f64) -> ServerSignals {
            let mut s = server("WINDOWS_OK", CHROME);
            s.protocol = "h3";
            s.geo_cc = Some(cc.into());
            s.geo_delta = 0;
            s.rtt_ms = Some(tcp); // H3 per-IP fallback
            s.rtt_exact = false;
            s.ja4 = None; // isolate RTT from the TLS/ALPN test fixture
            s.ja4_exact = false;
            s.tls_alpn.clear();
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_tcp_rtt_ms = Some(tcp); // exact token-bound WebSocket flow
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            s
        }

        // A setup under Nagle (about 2x the app RTT + 40 ms), and one round
        // trip of the same path (TCP_NODELAY).
        for setup in [325.0, 143.0] {
            let clean = merge(case("CZ", 140.0, 142.0, setup), None, false);
            assert_eq!(clean.action, "clean", "{:?}", clean.reasons);
            assert!(
                !clean.reasons.iter().any(|r| r.contains("RTT")),
                "reported clean CZ baseline must have no RTT finding: {:?}",
                clean.reasons
            );
        }

        for (cc, tcp, app, setup) in [
            ("NL", 584.0, 167.0, 372.0),
            ("NL", 214.0, 154.0, 345.0),
            ("AL", 677.0, 218.0, 521.0),
            ("AL", 292.0, 210.0, 507.0),
            ("AL", 238.0, 228.0, 506.0),
        ]
        .into_iter()
        .flat_map(|(cc, tcp, app, nagle)| [(cc, tcp, app, nagle), (cc, tcp, app, app + 2.0)])
        {
            let verdict = merge(case(cc, tcp, app, setup), None, false);
            assert!(
                verdict.anonymity >= crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
                "{cc} tcp={tcp} app={app}: anonymity={} reasons={:?}",
                verdict.anonymity,
                verdict.reasons
            );
            assert!(
                verdict
                    .reasons
                    .iter()
                    .any(|r| r.contains("WebSocket TCP RTT above allowed")),
                "{cc} tcp={tcp}: {:?}",
                verdict.reasons
            );
            // A detour is anonymity, not automation.
            assert_eq!(verdict.action, "clean", "{:?}", verdict.reasons);
            assert!(verdict.anonymity_flags.contains(&"tunnel latency"));
        }
    }

    /// With TCP_NODELAY the setup RTT is one round trip: on the TCP RTT for a
    /// direct client, on the app RTT through a relay. A US claim (180-310 ms,
    /// app allowance 350, read at the RTT's least: 368.4) over three /ws
    /// handshakes at 290 ms.
    #[test]
    fn a_one_round_trip_setup_tells_a_stall_from_a_small_relay_leg() {
        let us = |app: f64, setup: f64| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some("US".into());
            s.rtt_ms = Some(290.0);
            s.rtt_exact = true;
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(290.0);
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            let mut c = ClientSignals::default();
            c.locale.timezone = Some("Asia/Tokyo".into());
            c.locale.languages = vec!["en-US".into()];
            (merge(s.clone(), None, false), merge(s, Some(&c), false))
        };
        // A far direct client, and the same one with its renderer stalled 85
        // ms after the first frame: the setup sits on the TCP RTT.
        for (app, setup) in [(291.0, 292.0), (375.0, 292.0)] {
            let (v, tokyo) = us(app, setup);
            assert_eq!(v.anonymity, 0, "{app}: {:?}", v.reasons);
            assert!(
                !v.reasons.iter().any(|r| r.contains("RTT")),
                "{:?}",
                v.reasons
            );
            assert!(
                !has_code(&tokyo, "network.geo_rtt_timezone"),
                "{:?}",
                tokyo.reasons
            );
        }
        // A relay 85 ms from the client: its setup reads the app RTT, inside
        // the window (377.5 ms) but on the app RTT, so the excess was there at
        // the first frame. Under Nagle it reads the app RTT plus the server's
        // leg: the same.
        for setup in [377.0, 650.0] {
            let (v, tokyo) = us(375.0, setup);
            assert_eq!(
                v.anonymity,
                crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
                "{setup}: {:?}",
                v.reasons
            );
            assert!(
                v.reasons.iter().any(
                    |r| r == "WebSocket app-RTT above allowed geo range (tunnel/detour likely)"
                ),
                "{:?}",
                v.reasons
            );
            assert!(has_code(&v, "network.app_rtt"), "{:?}", v.reasons);
            assert!(
                has_code(&tokyo, "network.geo_rtt_timezone"),
                "{:?}",
                tokyo.reasons
            );
            assert_eq!(v.action, "clean");
        }
    }

    #[test]
    fn h3_fallback_plus_setup_catches_a_vpn_without_ws_tcp_capture() {
        let h3 = |cc: &str, per_ip: f64, app: f64, setup: f64| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.protocol = "h3";
            s.geo_cc = Some(cc.into());
            s.geo_delta = 0;
            s.rtt_ms = Some(per_ip);
            s.rtt_exact = false;
            s.ja4 = None;
            s.ja4_exact = false;
            s.tls_alpn.clear();
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_tcp_rtt_ms = None; // exact pcap correlation missed
            s.ws_tcp_pair_ms = None;
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            merge(s, None, false)
        };

        // Its own /ws path past the country ceiling, the setup on it: NL at 180
        // ms (ceiling 157, app allowance 197), a full tunnel claiming AL at 238
        // (225, 265).
        for (cc, per_ip, app, setup) in [("NL", 214.0, 180.0, 182.0), ("AL", 238.0, 238.5, 240.0)] {
            // One per-IP handshake, possibly a neighbour's: caught, but moderate.
            let verdict = h3(cc, per_ip, app, setup);
            assert_eq!(
                verdict.anonymity,
                crate::geo_rtt::UNCONFIRMED_RTT_PENALTY,
                "{cc}: {:?}",
                verdict.reasons
            );
            assert!(
                verdict
                    .reasons
                    .iter()
                    .any(|r| r.contains("per-IP TCP") && r.contains("setup RTT")),
                "{cc}: {:?}",
                verdict.reasons
            );
            assert_eq!(rtt_source(&verdict.reasons), "h3_ip");
        }
        // An NL VPN (per-IP 214 ms, app 154): its own path is in NL's band, so
        // only the untrusted per-IP RTT breaches, with a setup of one round
        // trip (156) or one under Nagle (345, 2x + 37 ms), which the app RTT
        // caps.
        for setup in [156.0, 345.0] {
            let verdict = h3("NL", 214.0, 154.0, setup);
            assert_eq!(verdict.anonymity, 0, "{setup}: {:?}", verdict.reasons);
            assert!(
                !verdict.reasons.iter().any(|r| r.contains("RTT")),
                "{setup}: {:?}",
                verdict.reasons
            );
        }
    }

    /// A CZ visitor over h3 whose /ws handshakes were not captured: the per-IP
    /// RTT (a neighbour's, or a retransmitted handshake) and a slow own path
    /// (185 ms, setup 187, against CZ's 170 ceiling) both look like a tunnel.
    /// With a Tokyo clock the bonus would make it anonymity 52, a challenge on
    /// sensitive sites. A clean visitor's 142 ms path, with a setup of one
    /// round trip (143) or one under Nagle (325), scores no RTT at all.
    #[test]
    fn the_h3_per_ip_fallback_never_reaches_the_timezone_bonus() {
        for per_ip in [200.0, 1140.0] {
            for (app, setup, rtt) in [(185.0, 187.0, 15), (142.0, 143.0, 0), (142.0, 325.0, 0)] {
                let verdict = |tz: &str| {
                    let mut s = server("WINDOWS_OK", CHROME);
                    s.protocol = "h3";
                    s.geo_cc = Some("CZ".into());
                    s.rtt_ms = Some(per_ip);
                    s.rtt_exact = false;
                    s.ja4 = None;
                    s.ja4_exact = false;
                    s.tls_alpn.clear();
                    s.ws_rtt_valid = true;
                    s.ws_rtt_connections = 3;
                    s.ws_rtt_samples = 18;
                    s.ws_rtt_ms = Some(app);
                    s.ws_setup_ms = Some(setup);
                    let mut c = ClientSignals::default();
                    c.locale.timezone = Some(tz.into());
                    c.locale.languages = vec!["en-US".into()];
                    merge(s, Some(&c), false)
                };
                let tokyo = verdict("Asia/Tokyo");
                // Unconfirmed RTT 15 + locale 12, under the 45 sensitive-site floor.
                assert_eq!(
                    tokyo.anonymity,
                    rtt + 12,
                    "{app}/{setup}: {:?}",
                    tokyo.reasons
                );
                assert!(tokyo.site_risk.government < 51, "{:?}", tokyo.site_risk);
                assert!(tokyo.site_risk.financial < 51, "{:?}", tokyo.site_risk);
                assert!(
                    !tokyo
                        .signals
                        .iter()
                        .any(|s| s.code == "network.geo_rtt_timezone"),
                    "{:?}",
                    tokyo.reasons
                );
                assert_eq!(
                    tokyo.reasons.iter().any(|r| r.starts_with("H3 per-IP")),
                    rtt > 0,
                    "{app}/{setup}: {:?}",
                    tokyo.reasons
                );
                let prague = verdict("Europe/Prague");
                assert_eq!(prague.anonymity, rtt, "{app}/{setup}: {:?}", prague.reasons);
                assert_eq!(prague.action, "clean");
            }
        }
    }

    #[test]
    fn two_agreeing_ws_handshakes_score_like_the_median() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.geo_cc = Some("NL".into());
        s.rtt_ms = Some(214.0);
        s.rtt_exact = false;
        s.ja4 = None;
        s.ja4_exact = false;
        s.tls_alpn.clear();
        s.ws_rtt_valid = true;
        s.ws_rtt_connections = 3;
        s.ws_rtt_samples = 18;
        s.ws_tcp_rtt_ms = None;
        s.ws_tcp_pair_ms = Some((214.0, 230.0));
        s.ws_rtt_ms = Some(154.0);
        s.ws_setup_ms = Some(345.0);
        let verdict = merge(s, None, false);
        assert!(
            verdict.anonymity >= crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
            "{:?}",
            verdict.reasons
        );
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r.starts_with("WebSocket TCP pair RTT above allowed")),
            "{:?}",
            verdict.reasons
        );
        assert!(!verdict.reasons.iter().any(|r| r.contains("per-IP")));
        assert_eq!(verdict.action, "clean", "{:?}", verdict.reasons);
        assert!(verdict.anonymity_flags.contains(&"tunnel latency"));
        assert_eq!(rtt_source(&verdict.reasons), "ws_pair");
    }

    #[test]
    fn a_straddling_pair_scores_nothing_and_supersedes_the_me_handshake() {
        for protocol in ["h2", "h3"] {
            let mut s = server("WINDOWS_OK", CHROME);
            s.protocol = protocol;
            s.tls_alpn = vec![protocol.into()];
            s.geo_cc = Some("CZ".into());
            s.rtt_exact = true;
            s.rtt_ms = Some(215.0);
            s.geo_delta = crate::geo_rtt::rtt_penalty("CZ", 215.0).0;
            s.geo_reason = "single TCP spike".into();
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_tcp_pair_ms = Some((140.0, 215.0));
            s.ws_rtt_ms = Some(154.0);
            s.ws_setup_ms = Some(160.0);
            assert!(!high_geo_rtt_detected(&s));
            let v = merge(s, None, false);
            assert_eq!(v.action, "clean", "{:?}", v.reasons);
            assert!(
                !v.reasons
                    .iter()
                    .any(|r| r.contains("RTT") || r.contains("spike")),
                "{:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn a_pair_is_below_the_floor_only_through_its_high_value() {
        let pair = |low: f64, high: f64| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = Some("NL".into());
            s.ws_rtt_valid = true;
            s.ws_tcp_pair_ms = Some((low, high));
            ws_tcp_geo_penalty(&s)
        };
        let (points, reason) = pair(5.0, 8.0);
        assert_eq!(points, crate::geo_rtt::rtt_penalty("NL", 8.0).0);
        assert!(points > 0);
        assert!(reason.starts_with("WebSocket TCP pair RTT"), "{reason}");
        assert_eq!(pair(5.0, 140.0), (0, String::new()));
    }

    #[test]
    fn the_h3_fallback_no_longer_suppresses_the_app_rtt() {
        // A slow setup either contradicts the per-IP baseline (240) or agrees
        // with it (405); the app RTT is this client's own and keeps its 30.
        for setup in [240.0, 405.0] {
            let mut s = server("WINDOWS_OK", CHROME);
            s.protocol = "h3";
            s.geo_cc = Some("CZ".into());
            s.rtt_ms = Some(200.0);
            s.rtt_exact = false;
            s.ja4 = None;
            s.ja4_exact = false;
            s.tls_alpn.clear();
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 6;
            s.ws_rtt_ms = Some(400.0);
            s.ws_setup_ms = Some(setup);
            assert!(h3_fallback_setup_extreme(&s));
            let v = merge(s, None, false);
            assert_eq!(
                v.anonymity,
                crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
                "{:?}",
                v.reasons
            );
            assert!(
                v.signals.iter().any(|s| s.code == "network.app_rtt"),
                "{:?}",
                v.reasons
            );
            assert!(
                !v.reasons.iter().any(|r| r.contains("per-IP")),
                "{:?}",
                v.reasons
            );
            assert_eq!(rtt_source(&v.reasons), "app");
        }
    }

    #[test]
    fn rtt_source_names_the_ladder_rung() {
        for (reason, source) in [
            (
                "WebSocket TCP pair RTT above allowed geo range (tunnel/detour likely)",
                "ws_pair",
            ),
            (
                "WebSocket TCP RTT impossibly low for geo (proxy/VPN)",
                "ws_median",
            ),
            (
                "H3 per-IP TCP RTT and token-bound setup RTT both exceed geo allowance (unconfirmed single sample)",
                "h3_ip",
            ),
            (
                "WebSocket app-RTT well above TCP handshake RTT (relay/tunnel detour)",
                "app",
            ),
            (
                "app-RTT above allowed geo range (tunnel/detour likely)",
                "app",
            ),
            // v21's and /me's own SYN.
            ("RTT far above geo range (tunnel/detour likely)", "syn"),
            ("RTT above allowed geo range (tunnel/detour likely)", "syn"),
            (
                "QUIC RTT above allowed geo range (tunnel/detour likely)",
                "quic",
            ),
            ("QUIC RTT impossibly low for geo (proxy/VPN)", "quic"),
        ] {
            let reasons = vec![
                "Browser UA on a datacenter/hosting IP (x)".into(),
                reason.into(),
            ];
            assert_eq!(rtt_source(&reasons), source, "{reason}");
        }
        let bonus =
            "Extreme geo-RTT plus remote browser timezone strongly corroborate a tunnel/VPN";
        assert_eq!(rtt_source(&[bonus.into()]), "-");
        assert_eq!(rtt_source(&[]), "-");
    }

    /// An h3 page load whose /ws handshakes were not captured: an NL VPN
    /// (per-IP 214 ms against NL's 157 ceiling; its own path, app 180 ms and
    /// setup 182, past it too but under the 197 app allowance), which the
    /// per-IP fallback scores 15.
    fn nl_h3_without_ws_handshakes(quic: Option<(f64, f64)>) -> ServerSignals {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.geo_cc = Some("NL".into());
        s.rtt_ms = Some(214.0);
        s.rtt_exact = false;
        s.ja4 = None;
        s.ja4_exact = false;
        s.tls_alpn.clear();
        s.ws_rtt_valid = true;
        s.ws_rtt_connections = 3;
        s.ws_rtt_samples = 18;
        s.ws_rtt_ms = Some(180.0);
        s.ws_setup_ms = Some(182.0);
        s.ws_tcp_window = true;
        s.quic_rtt_ms = quic;
        s
    }

    #[test]
    fn the_quic_rtt_stands_in_for_missing_ws_handshakes() {
        let verdict = merge(
            nl_h3_without_ws_handshakes(Some((214.3, 216.0))),
            None,
            false,
        );
        assert_eq!(
            verdict.anonymity,
            crate::geo_rtt::HIGH_GEO_RTT_PENALTY,
            "{:?}",
            verdict.reasons
        );
        assert!(
            verdict
                .reasons
                .iter()
                .any(|r| r == "QUIC RTT above allowed geo range (tunnel/detour likely)"),
            "{:?}",
            verdict.reasons
        );
        assert!(!verdict.reasons.iter().any(|r| r.starts_with("H3 per-IP")));
        assert_eq!(rtt_source(&verdict.reasons), "quic");
        let rtt = verdict
            .signals
            .iter()
            .find(|s| s.code == "network.geo_rtt")
            .unwrap();
        assert_eq!(rtt.axis, Axis::Anonymity);
        assert!(verdict.anonymity_flags.contains(&"tunnel latency"));
        assert_eq!(verdict.action, "clean");
        let mut c = ClientSignals::default();
        c.locale.timezone = Some("Asia/Tokyo".into());
        c.locale.languages = vec!["en-US".into()];
        let tokyo = merge(
            nl_h3_without_ws_handshakes(Some((214.3, 216.0))),
            Some(&c),
            false,
        );
        assert!(
            tokyo
                .signals
                .iter()
                .any(|s| s.code == "network.geo_rtt_timezone"),
            "{:?}",
            tokyo.reasons
        );
        // In band: the per-IP rung stands.
        let clean = merge(
            nl_h3_without_ws_handshakes(Some((130.0, 133.0))),
            None,
            false,
        );
        let before = merge(nl_h3_without_ws_handshakes(None), None, false);
        assert_eq!(clean.anonymity, before.anonymity, "{:?}", clean.reasons);
        assert_eq!(clean.anonymity, crate::geo_rtt::UNCONFIRMED_RTT_PENALTY);
        assert_eq!(rtt_source(&clean.reasons), "h3_ip", "{:?}", clean.reasons);
        // Inside the margin: min 166 is 9 ms over NL's 157 ceiling.
        assert_eq!(crate::geo_rtt::expected_band("NL").map(|b| b.1), Some(157));
        let margin = merge(
            nl_h3_without_ws_handshakes(Some((166.0, 170.0))),
            None,
            false,
        );
        assert_eq!(rtt_source(&margin.reasons), "h3_ip", "{:?}", margin.reasons);
        // Without the batch (GET /me), nothing.
        let mut get = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        get.ws_rtt_valid = false;
        let get = merge(get, None, false);
        assert!(
            !get.reasons.iter().any(|r| r.starts_with("QUIC ")),
            "{:?}",
            get.reasons
        );
        // Nor once the batch may have had handshakes that aged out since: the
        // per-IP rung stands.
        let mut aged = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        aged.ws_tcp_window = false;
        let aged = merge(aged, None, false);
        assert_eq!(aged.reasons, before.reasons);
        assert_eq!(rtt_source(&aged.reasons), "h3_ip");
    }

    #[test]
    fn agreeing_ws_handshakes_outrank_the_quic_rtt() {
        let mut s = nl_h3_without_ws_handshakes(Some((130.0, 133.0)));
        s.ws_tcp_rtt_ms = Some(214.0);
        let verdict = merge(s, None, false);
        assert_eq!(
            rtt_source(&verdict.reasons),
            "ws_median",
            "{:?}",
            verdict.reasons
        );
        assert!(!verdict.reasons.iter().any(|r| r.starts_with("QUIC ")));
        let mut s = nl_h3_without_ws_handshakes(Some((214.3, 216.0)));
        s.ws_tcp_pair_ms = Some((128.0, 134.0));
        let verdict = merge(s, None, false);
        assert!(
            !verdict.reasons.iter().any(|r| r.starts_with("QUIC ")),
            "{:?}",
            verdict.reasons
        );
        assert!(!high_geo_rtt_detected(&verdict.server));
    }

    #[test]
    fn the_quic_floor_reads_the_smoothed_rtt_and_the_ceiling_the_minimum() {
        let (low, high) = crate::geo_rtt::expected_band("AU").unwrap();
        let (low, high) = (f64::from(low), f64::from(high));
        let quic = |pair| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.protocol = "h3";
            s.geo_cc = Some("AU".into());
            s.rtt_ms = None;
            s.rtt_exact = false;
            s.ws_rtt_valid = true;
            s.ws_rtt_connections = 3;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(low + 20.0);
            s.ws_tcp_window = true;
            s.quic_rtt_ms = Some(pair);
            quic_rtt_geo_penalty(&s)
        };
        assert_eq!(quic((2.0, low + 5.0)).0, 0);
        assert_eq!(
            quic((2.0, 3.0)),
            (40, "QUIC RTT impossibly low for geo (proxy/VPN)".into())
        );
        assert_eq!(quic((high - 5.0, high + 150.0)).0, 0);
        // The minimum less its 10 ms queue or the RTT's margin, whichever
        // is more.
        let edge = (high + crate::geo_rtt::QUIC_CEILING_MARGIN_MS)
            .max(high / (1.0 - crate::geo_rtt::RTT_MARGIN));
        assert_eq!(quic((edge - 1.0, edge + 2.0)).0, 0);
        assert_eq!(
            quic((edge + 1.0, edge + 2.0)).0,
            crate::geo_rtt::HIGH_GEO_RTT_PENALTY
        );
    }

    /// h3 page loads without two agreeing /ws handshakes, as they score
    /// without a QUIC RTT.
    fn h3_rtt_cases() -> Vec<(&'static str, ServerSignals, Option<ClientSignals>)> {
        let base = |cc: &str, per_ip: Option<f64>, app: f64, setup: f64| {
            let mut s = nl_h3_without_ws_handshakes(None);
            s.geo_cc = Some(cc.into());
            s.rtt_ms = per_ip;
            s.ws_rtt_ms = Some(app);
            s.ws_setup_ms = Some(setup);
            s
        };
        let mut tokyo = ClientSignals::default();
        tokyo.locale.timezone = Some("Asia/Tokyo".into());
        tokyo.locale.languages = vec!["en-US".into()];
        vec![
            (
                "NL app 154 Tokyo",
                base("NL", Some(214.0), 154.0, 156.0),
                None,
            ),
            (
                "NL app 250 Tokyo",
                base("NL", None, 250.0, 230.0),
                Some(tokyo),
            ),
            ("NL tunnel", base("NL", Some(300.0), 300.0, 300.0), None),
            (
                "NL bufferbloat",
                base("NL", Some(135.0), 300.0, 300.0),
                None,
            ),
            ("IN app 300", base("IN", None, 300.0, 300.0), None),
            (
                "NL own path 180",
                base("NL", Some(214.0), 180.0, 182.0),
                None,
            ),
        ]
    }

    #[test]
    fn a_quic_rtt_never_lowers_the_anonymity() {
        for (name, s, c) in h3_rtt_cases() {
            let without = merge(s.clone(), c.as_ref(), false);
            for min in [
                2.0, 20.0, 60.0, 100.0, 130.0, 140.0, 160.0, 214.0, 300.0, 400.0,
            ] {
                for smoothed in [min, min + 3.0, min + 150.0, 214.0, 290.0, 300.0] {
                    if smoothed < min {
                        continue;
                    }
                    let mut q = s.clone();
                    q.quic_rtt_ms = Some((min, smoothed));
                    let with = merge(q, c.as_ref(), false);
                    assert!(
                        with.anonymity >= without.anonymity,
                        "{name} ({min}, {smoothed}): {:?} vs {:?}",
                        with.reasons,
                        without.reasons
                    );
                    let rtt = with
                        .signals
                        .iter()
                        .filter(|s| matches!(s.code, "network.geo_rtt" | "network.app_rtt"))
                        .count();
                    assert!(rtt <= 1, "{name} ({min}, {smoothed}): {:?}", with.reasons);
                }
            }
        }
    }

    #[test]
    fn a_forged_quic_minimum_keeps_the_app_rtt_finding() {
        let (_, s, c) = h3_rtt_cases().swap_remove(1);
        let without = merge(s.clone(), c.as_ref(), false);
        let mut q = s;
        q.quic_rtt_ms = Some((60.0, 214.0));
        let with = merge(q, c.as_ref(), false);
        assert_eq!(with.anonymity, without.anonymity);
        assert_eq!(with.anonymity, 52, "{:?}", with.reasons);
        assert_eq!(with.reasons, without.reasons);
        assert!(
            with.reasons
                .iter()
                .any(|r| r == "WebSocket app-RTT above allowed geo range (tunnel/detour likely)"),
            "{:?}",
            with.reasons
        );
        assert!(
            with.signals
                .iter()
                .any(|s| s.code == "network.geo_rtt_timezone")
        );
        // Bufferbloat: a smoothed RTT the client can shape is no veto.
        let (_, s, _) = h3_rtt_cases().swap_remove(3);
        let without = merge(s.clone(), None, false);
        let mut q = s;
        q.quic_rtt_ms = Some((140.0, 290.0));
        let with = merge(q, None, false);
        assert_eq!(with.anonymity, without.anonymity);
        assert_eq!(with.anonymity, crate::geo_rtt::HIGH_GEO_RTT_PENALTY);
    }

    #[test]
    fn extreme_app_rtt_plus_remote_timezone_is_strong_anonymity() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.tls_alpn = vec!["h3".into()];
        s.geo_cc = Some("RO".into());
        s.geo_delta = 0;
        s.rtt_ms = None;
        s.rtt_exact = false;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(404.0);
        s.ws_rtt_samples = 6;
        let mut c = ClientSignals::default();
        c.locale.timezone = Some("Asia/Tokyo".into());
        c.locale.languages = vec!["en-US".into()];

        let v = merge(s, Some(&c), false);
        // RTT 30 + corroborating timezone 18 (group cap 40) + locale 12.
        assert_eq!(v.anonymity, 52, "{:?}", v.reasons);
        assert_eq!((v.score, v.action), (1, "clean"), "{:?}", v.reasons);
        assert_eq!(v.site_risk.government, 51, "a sensitive site challenges");
        assert!(
            v.signals
                .iter()
                .any(|s| s.code == "network.geo_rtt_timezone" && s.axis == Axis::Anonymity),
            "{:?}",
            v.reasons
        );
    }

    fn has_code(v: &MeVerdict, code: &str) -> bool {
        v.signals.iter().any(|s| s.code == code)
    }

    /// The pings' net app RTT (`ws_net_rtt_ms`) stands in for the JS RTT
    /// over every baseline; the paired gap and ratio only beside the page
    /// load's three handshakes.
    #[test]
    fn app_rtt_takes_the_net_app_rtt_in_every_branch() {
        let measured = |app: f64, net: Option<f64>| {
            let mut s = server("WINDOWS_OK", CHROME);
            s.geo_cc = None;
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_rtt_ms = Some(app);
            s.ws_net_rtt_ms = net;
            s
        };
        let app_rtt = |s: ServerSignals| {
            let v = merge(s, None, false);
            has_code(&v, "network.app_rtt") || has_code(&v, "network.relay_leg")
        };
        // The page load's own handshakes.
        let ws_tcp = |net| {
            let mut s = measured(150.0, net);
            s.rtt_exact = false;
            s.ws_tcp_rtt_ms = Some(10.0);
            s
        };
        assert!(app_rtt(ws_tcp(None)));
        assert!(!app_rtt(ws_tcp(Some(20.0))));
        // This connection's own exact handshake.
        let exact = |net| {
            let mut s = measured(150.0, net);
            (s.rtt_ms, s.rtt_exact) = (Some(2.0), true);
            s
        };
        assert!(app_rtt(exact(None)));
        assert!(!app_rtt(exact(Some(12.0))));
        // The h3 per-IP baseline (moderate tier only).
        let h3 = |net| {
            let mut s = measured(284.0, net);
            s.protocol = "h3";
            s.tls_alpn = vec!["h3".into()];
            (s.rtt_ms, s.rtt_exact) = (Some(137.0), false);
            s.ws_setup_ms = Some(286.6);
            s
        };
        assert!(app_rtt(h3(None)));
        assert!(!app_rtt(h3(Some(140.0))));

        // A queue built after two of the three handshakes: paired, no gap.
        let queue = |tcp: Option<f64>, pair: Option<(f64, f64)>, exact: bool| {
            let mut s = measured(362.0, None);
            (s.rtt_ms, s.rtt_exact) = (Some(51.0), exact);
            (s.ws_tcp_rtt_ms, s.ws_tcp_pair_ms) = (tcp, pair);
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(1.0), Some(1.02));
            s
        };
        assert!(!app_rtt(queue(Some(51.0), None, false)));
        // Over a pair of two or the connection's own handshake the paired
        // values stand for other handshakes: not used.
        assert!(app_rtt(queue(None, Some((50.0, 51.0)), false)));
        assert!(app_rtt(queue(None, None, true)));

        // The app-geo extreme the timezone bonus corroborates (RO over h3,
        // no handshake): the net app RTT is inside Romania's allowance.
        let ro = |net| {
            let mut s = measured(404.0, net);
            s.protocol = "h3";
            s.tls_alpn = vec!["h3".into()];
            s.geo_cc = Some("RO".into());
            (s.rtt_ms, s.rtt_exact) = (None, false);
            s
        };
        let mut c = ClientSignals::default();
        c.locale.timezone = Some("Asia/Tokyo".into());
        assert!(high_geo_rtt_detected(&ro(None)));
        assert!(!high_geo_rtt_detected(&ro(Some(150.0))));
        let v = merge(ro(None), Some(&c), false);
        assert!(has_code(&v, "network.geo_rtt_timezone"), "{:?}", v.reasons);
        let v = merge(ro(Some(150.0)), Some(&c), false);
        assert!(
            !has_code(&v, "network.geo_rtt_timezone") && !has_code(&v, "network.app_rtt"),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn a_batch_timed_while_the_server_lagged_reads_its_times_less_the_lag() {
        // Each rule that reads a high app or setup RTT keeps its finding while
        // the time less the server's lag still clears it (10 ms here), and
        // loses it where that lag alone could have made it.
        let lagged = |mut s: ServerSignals, lag_ms: f64| {
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            (s.ws_rtt_lagged, s.ws_rtt_lag_ms) = (lag_ms > 0.0, lag_ms);
            s
        };
        let app_rtt = |s: ServerSignals| {
            let v = merge(s, None, false);
            has_code(&v, "network.app_rtt") || has_code(&v, "network.relay_leg")
        };
        // The gap tiers over the page load's handshakes and the connection's
        // own one (`network.relay_leg`), and over the h3 per-IP baseline:
        // 20, 28 and 22 ms past their bars.
        let ws_tcp = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.geo_cc, s.ws_rtt_ms, s.ws_tcp_rtt_ms) = (None, Some(150.0), Some(10.0));
            lagged(s, lag)
        };
        let exact = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.geo_cc, s.ws_rtt_ms) = (None, Some(150.0));
            (s.rtt_ms, s.rtt_exact) = (Some(2.0), true);
            lagged(s, lag)
        };
        let h3 = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.geo_cc, s.protocol, s.tls_alpn) = (None, "h3", vec!["h3".into()]);
            (s.rtt_ms, s.rtt_exact) = (Some(137.0), false);
            (s.ws_rtt_ms, s.ws_setup_ms) = (Some(284.0), Some(286.6));
            lagged(s, lag)
        };
        let baselines: [&dyn Fn(f64) -> ServerSignals; 3] = [&ws_tcp, &exact, &h3];
        for s in baselines {
            assert!(app_rtt(s(0.0)));
            assert!(app_rtt(s(10.0)));
            assert!(!app_rtt(s(140.0)));
        }
        // A ready frame read late discounts the setup RTT only: the replies'
        // app RTT keeps its leg beside a setup that may be all server lag.
        let mut late_setup = ws_tcp(0.0);
        late_setup.ws_setup_ms = Some(150.0);
        (late_setup.ws_rtt_lagged, late_setup.ws_setup_lag_ms) = (true, 140.0);
        assert!(app_rtt(late_setup));

        // The app-geo extreme and the timezone bonus it corroborates (RO
        // over h3, no handshake: 404 ms against a 230 ms allowance).
        let ro = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.protocol, s.tls_alpn) = ("h3", vec!["h3".into()]);
            (s.geo_cc, s.ws_rtt_ms) = (Some("RO".into()), Some(404.0));
            (s.rtt_ms, s.rtt_exact) = (None, false);
            lagged(s, lag)
        };
        let mut c = ClientSignals::default();
        c.locale.timezone = Some("Asia/Tokyo".into());
        assert!(high_geo_rtt_detected(&ro(0.0)));
        assert!(high_geo_rtt_detected(&ro(10.0)));
        assert!(has_code(
            &merge(ro(10.0), Some(&c), false),
            "network.geo_rtt_timezone"
        ));
        assert!(!high_geo_rtt_detected(&ro(200.0)));
        let v = merge(ro(200.0), Some(&c), false);
        assert!(
            !has_code(&v, "network.geo_rtt_timezone") && !has_code(&v, "network.app_rtt"),
            "{:?}",
            v.reasons
        );

        // The h3 per-IP baseline beside a slow setup (CZ ceiling 170 + 10).
        let fallback = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.protocol, s.tls_alpn) = ("h3", Vec::new());
            (s.ja4, s.ja4_exact) = (None, false);
            s.geo_cc = Some("CZ".into());
            (s.rtt_ms, s.rtt_exact) = (Some(200.0), false);
            (s.ws_rtt_ms, s.ws_setup_ms) = (Some(400.0), Some(405.0));
            lagged(s, lag)
        };
        assert!(h3_fallback_setup_extreme(&fallback(0.0)));
        assert!(h3_fallback_setup_extreme(&fallback(10.0)));
        assert!(!h3_fallback_setup_extreme(&fallback(300.0)));
        let v = merge(fallback(300.0), None, false);
        assert_eq!(v.anonymity, 0, "{:?}", v.reasons);

        // Lag only adds: below the floor still counts.
        let near = |lag| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.rtt_ms, s.rtt_exact) = (None, false);
            (s.geo_cc, s.ws_rtt_ms) = (Some("DE".into()), Some(20.0));
            lagged(s, lag)
        };
        assert!(app_rtt(near(0.0)));
        assert!(app_rtt(near(500.0)));
    }

    /// A relay the pings see (handshakes 10 ms, pings and JS 50 ms) is
    /// logged as `ws_ping=relay` and scores nothing new: no code, no
    /// anonymity, and no corroboration of an MSS-only VPN label.
    #[test]
    fn the_relay_class_scores_nothing_new() {
        for label in ["WINDOWS_OK", "WINDOWS_VPN"] {
            let mut s = server(label, CHROME);
            s.geo_cc = None;
            s.rtt_exact = false;
            s.ws_rtt_valid = true;
            s.ws_rtt_samples = 18;
            s.ws_tcp_rtt_ms = Some(10.0);
            s.ws_rtt_ms = Some(50.0);
            let before = merge(s.clone(), Some(&real_browser_client()), true);
            s.ws_stack_rtt_ms = Some(50.0);
            s.ws_net_rtt_ms = Some(50.0);
            (s.ws_pair_gap_ms, s.ws_pair_ratio) = (Some(40.0), Some(5.0));
            s.ws_stack_excess_ms = Some(40.0);
            s.ws_ping = "relay";
            let v = merge(s, Some(&real_browser_client()), true);
            assert!(!has_code(&v, "network.app_rtt"), "{:?}", v.reasons);
            assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
            assert_eq!(
                (v.score, v.anonymity, &v.anonymity_flags),
                (before.score, before.anonymity, &before.anonymity_flags),
                "{label}: {:?}",
                v.reasons
            );
            assert_eq!(v.anonymity, 0, "{label}: {:?}", v.reasons);
        }
    }

    #[test]
    fn app_rtt_moderate_tier_needs_five_samples_through_merge() {
        // Same capture but only 3 samples — too weak a denoiser, so no app-RTT
        // reason (the moderate tier is the only one that could fire at ratio 2.05×).
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = Some("DE".into());
        s.geo_delta = 0;
        s.rtt_ms = Some(138.0);
        s.rtt_exact = true;
        s.ws_rtt_valid = true;
        s.ws_rtt_ms = Some(283.5);
        s.ws_rtt_samples = 3;
        let v = merge(s, None, false);
        assert!(
            !v.reasons.iter().any(|r| r.contains("app-RTT")),
            "3 clustered samples must not reach the moderate app-RTT tier: {:?}",
            v.reasons
        );
        assert!(!has_code(&v, "network.relay_leg"), "{:?}", v.reasons);
    }

    #[test]
    fn permission_inconsistency_code_survives_headless_suffix() {
        // The /me phrasing carries a "(headless)" suffix; detection_signal must
        // still code it as permission-inconsistency (not headless_hint) so it
        // dedups against the v21 phrasing on the client rather than double-rendering.
        let sig = detection_signal("Notification/permission state inconsistency (headless)");
        assert_eq!(sig.code, "automation.permission_inconsistency");
        // And the app-RTT reasons get their dedicated code, not network.geo_rtt.
        let ar = detection_signal(
            "WebSocket app-RTT well above TCP handshake RTT (relay/tunnel detour)",
        );
        assert_eq!(ar.code, "network.app_rtt");
    }

    #[test]
    fn quic_stack_findings_have_their_own_codes_on_the_automation_axis() {
        for (reason, code) in [
            (
                "QUIC Initial violated minimum-size/CID/packet-number invariants",
                "protocol.quic_initial",
            ),
            // The v21 phrasing.
            (
                "QUIC Initial violated protocol invariants",
                "protocol.quic_initial",
            ),
            (
                "QUIC transport parameters are not Chromium's (no GREASE parameter)",
                "protocol.quic_fingerprint",
            ),
            (
                "QUIC first Initial packet is numbered 0, not Chromium's: its QUIC stack numbers a connection's first packet 1",
                "protocol.quic_fingerprint",
            ),
        ] {
            let sig = detection_signal(reason);
            assert_eq!((sig.code, sig.axis), (code, Axis::Automation), "{reason}");
        }
        // Anchored: an AS organisation cannot route its finding there.
        let sig = detection_signal(
            "Browser UA on a datacenter/hosting IP (QUIC transport parameters Ltd)",
        );
        assert_eq!(sig.code, "network.datacenter");
    }

    #[test]
    fn the_datacenter_code_is_anchored_against_the_as_name() {
        // The AS organisation is its operator's choice: "storage" in a hosting
        // organisation's name must not make the finding `browser.storage`
        // (automation).
        for org in [
            "Net Cloud Storage LLC",
            "No Risk Signals Hosting",
            "Intercepting Proxy Cloud",
            "UDP Egress Cloud",
            "Decoy Hosting",
            "Navigator.webdriver Hosting",
            "Headless Servers Ltd",
            "WebGL GPU Cloud",
        ] {
            for reason in [
                format!("Browser UA on a datacenter/hosting IP ({org})"),
                format!("Connection from datacenter/hosting network ({org})"),
            ] {
                let sig = detection_signal(&reason);
                assert_eq!(
                    (sig.code, sig.axis),
                    ("network.datacenter", Axis::Anonymity),
                    "{reason}"
                );
            }
        }
        let scored = |org: &str| {
            let mut s = server("WINDOWS_OK", CHROME);
            (s.datacenter, s.datacenter_by_name_only) = (true, true);
            (s.asn, s.asn_org) = (Some(206278), Some(org.into()));
            merge(s, None, false)
        };
        for org in ["Net Cloud Storage LLC", "Example Hosting Ltd"] {
            let v = scored(org);
            assert_eq!(
                (v.score, v.action, v.anonymity),
                (1, "clean", 25),
                "{org}: {:?}",
                v.reasons
            );
            assert_eq!(
                v.signals
                    .iter()
                    .map(|x| (x.code, x.axis))
                    .collect::<Vec<_>>(),
                [("network.datacenter", Axis::Anonymity)],
                "{org}"
            );
        }
    }

    #[test]
    fn quic_stack_mismatch_counts_only_over_h3_for_an_expected_browser() {
        let reason = "QUIC transport parameters are not Chromium's (no GREASE parameter)";
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.ja4 = Some("q13d0310h3_55b375c5d22e_x".into());
        s.tls_alpn = vec!["h3".into()];
        s.quic_stack = Some((30, reason.into()));
        let found = |s: ServerSignals| merge(s, None, false).reasons.iter().any(|r| r == reason);
        assert!(found(s.clone()));
        // A stale value on another protocol, or a UA that is not expected to
        // speak h3 (headless, curl, bots), is not judged.
        let mut h2 = s.clone();
        h2.protocol = "h2";
        h2.tls_alpn = vec!["h2".into()];
        assert!(!found(h2));
        let mut headless = s;
        headless.expected_h3 = false;
        assert!(!found(headless));
    }

    #[test]
    fn http3_preface_is_one_transport_finding_with_the_other_stack_parts() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.protocol = "h3";
        s.tls_alpn = vec!["h3".into()];
        s.h3 = Some(crate::h3_tap::tests::print("curl8.14"));
        let automation = |v: &MeVerdict| -> Vec<&'static str> {
            v.signals
                .iter()
                .filter(|x| x.axis == Axis::Automation)
                .map(|x| x.code)
                .collect()
        };
        let v = merge(s.clone(), None, true);
        assert_eq!(
            automation(&v),
            ["protocol.h3_fingerprint"],
            "{:?}",
            v.reasons
        );
        assert_eq!(v.score, 25);
        // A weaker TLS part joins it; a stronger one sets the points.
        s.tls_grease = Some(false); // 20
        let v = merge(s.clone(), None, true);
        assert_eq!((v.score, v.reasons.len()), (25, 1), "{:?}", v.reasons);
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into()); // 30
        s.tls_non_chromium_suites = true;
        let v = merge(s.clone(), None, true);
        assert_eq!((v.score, v.reasons.len()), (30, 1), "{:?}", v.reasons);
        assert_eq!(automation(&v), ["protocol.h3_fingerprint"]);
        // Chrome's own preface: nothing.
        s.h3 = Some(crate::h3_tap::tests::print("chrome155_full"));
        s.tls_grease = Some(true);
        s.ja4 = Some("t13d1516h2_8daaf6152771_806a8c22fdea".into());
        s.tls_non_chromium_suites = false;
        assert_eq!(merge(s, None, true).score, 1);
    }

    #[test]
    fn interception_resting_on_the_quic_layers_alone_does_not_corroborate_a_clamped_mss() {
        // A phone on a GTP-clamped carrier (an MSS-only VPN label) whose page
        // rendered normally, over an app's own QUIC stack.
        let mut s = server("WINDOWS_VPN", CHROME);
        s.protocol = "h3";
        s.tls_alpn = vec!["h3".into()];
        s.h3 = Some(crate::h3_tap::tests::print("quinn0.11"));
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        let codes = |s: &ServerSignals| -> Vec<&'static str> {
            let v = merge(s.clone(), Some(&c), true);
            assert_eq!(v.score, 1, "{:?}", v.reasons);
            v.signals.iter().map(|x| x.code).collect()
        };
        assert_eq!(codes(&s), ["network.interception"]);
        // The transport parameters, alone or beside it: the same.
        s.quic_stack = Some((
            30,
            "QUIC transport parameters are not Chromium's (no version list with a reserved version)".into(),
        ));
        assert_eq!(codes(&s), ["network.interception"]);
        s.h3 = None;
        assert_eq!(codes(&s), ["network.interception"]);
        // Interception that shows outside QUIC as well, over the phone's own
        // SYN, is on-device too: still no tunnel.
        s.sni_host = Some((
            15,
            "TLS server name (SNI) cdn.example differs from the HTTP Host bot.pwn-all.com: domain fronting or a forged Host (a browser takes both from one URL)".into(),
        ));
        assert_eq!(codes(&s), ["network.interception"]);
    }

    const QUIC_TEMPLATE: &str = "QUIC ClientHello is not Chromium's: its extensions are in ascending codepoint order, a fixed template (Chromium shuffles them on every connection)";
    const QUIC_NO_VERSION_LIST: &str =
        "QUIC transport parameters are not Chromium's (no version list with a reserved version)";

    fn automation_codes(v: &MeVerdict) -> Vec<&'static str> {
        v.signals
            .iter()
            .filter(|x| x.axis == Axis::Automation)
            .map(|x| x.code)
            .collect()
    }

    #[test]
    fn a_template_quic_hello_lands_a_spoofed_chrome_in_challenge() {
        // curl_cffi 0.16.3 chrome150 over HTTP/3 from a datacenter: no SYN,
        // Chrome's JA4q and transport parameters, its extensions sorted, a
        // navigation's Fetch-Metadata on GET /me.
        const CURL_CFFI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        let mut s = server("UNKNOWN", CURL_CFFI);
        assert!(s.expected_h3);
        s.protocol = "h3";
        (s.tcp_sig, s.mss, s.mtu, s.hops, s.fp_exact) = (None, None, None, None, false);
        s.ja4 = Some("q13d0311h3_55b375c5d22e_653d80c3fe9d".into());
        s.ja4_exact = true;
        s.tls_grease = Some(false);
        s.tls_alpn = vec!["h3".into()];
        s.quic_version = Some(1);
        s.quic_tp = Some("g1v1r1".into());
        s.quic_initial_valid = Some(true);
        s.quic_stack = Some((45, QUIC_TEMPLATE.into()));
        s.quic_ext_sorted = Some(true);
        s.fetch_metadata_missing = true;
        s.datacenter = true;
        s.asn_org = Some("Hostinger International Limited".into());
        let v = merge(s.clone(), None, false);
        assert_eq!((v.score, v.action), (55, "challenge"), "{:?}", v.reasons);
        assert_eq!(
            automation_codes(&v),
            ["protocol.quic_fingerprint", "protocol.fetch_metadata"]
        );
        let datacenter = v
            .signals
            .iter()
            .find(|x| x.code == "network.datacenter")
            .expect("datacenter");
        assert_eq!(datacenter.axis, Axis::Anonymity);
        assert_eq!(v.modalities, [("net", 55)]);
        assert!(!v.gated);
        // With the fetch() tuple it only observes.
        s.fetch_metadata_missing = false;
        let v = merge(s, None, false);
        assert_eq!((v.score, v.action), (45, "observe"), "{:?}", v.reasons);
        assert_eq!(automation_codes(&v), ["protocol.quic_fingerprint"]);
    }

    #[test]
    fn a_template_quic_part_leads_the_stack_finding() {
        let joined = format!("{QUIC_TEMPLATE}; {QUIC_NO_VERSION_LIST}");
        let mut s = over_h3(server("WINDOWS_OK", CHROME), None);
        s.quic_stack = Some((45, joined.clone()));
        let one = |s: &ServerSignals, code: &str| {
            let v = merge(s.clone(), None, true);
            assert_eq!(v.score, 45, "{:?}", v.reasons);
            assert_eq!(automation_codes(&v), [code], "{:?}", v.reasons);
            v
        };
        let v = one(&s, "protocol.quic_fingerprint");
        assert!(v.reasons[0].starts_with(&joined), "{:?}", v.reasons);
        // Beside a differing HTTP/3 preface it is that finding, as documented.
        let mut preface = s.clone();
        preface.h3 = Some(crate::h3_tap::tests::print("quinn0.11"));
        one(&preface, "protocol.h3_fingerprint");
        // A /ws hello of another stack (30) or a key-share part (30) sorts
        // after the template.
        let curl = SiblingHello {
            ja4: "t13d1517h1_1d37bd780c83_2295c334e001".into(),
            non_chromium_suites: true,
            ..ws_hello()
        };
        let mut ws = over_h3(server("WINDOWS_OK", CHROME), Some(curl));
        ws.quic_stack = s.quic_stack.clone();
        let v = one(&ws, "protocol.quic_fingerprint");
        assert!(v.reasons[0].starts_with(QUIC_TEMPLATE), "{:?}", v.reasons);
        assert!(v.reasons[0].contains("WebSocket"), "{:?}", v.reasons);
        let mut key_share = s;
        key_share.tls_semantic_issues = crate::tls_fp::ISSUE_KEY_SHARE_ORDER;
        let v = one(&key_share, "protocol.quic_fingerprint");
        assert!(v.reasons[0].contains("key shares"), "{:?}", v.reasons);
    }

    #[test]
    fn a_sorted_quic_hello_outweighs_a_semantic_finding() {
        // A semantic violation (35 here) replaces the stack; a stronger QUIC
        // part raises it, so more evidence never scores lower.
        let mut s = over_h3(server("WINDOWS_OK", CHROME), None);
        s.quic_initial_valid = Some(false);
        s.quic_stack = Some((45, QUIC_TEMPLATE.into()));
        let v = merge(s.clone(), None, true);
        assert_eq!(v.score, 45, "{:?}", v.reasons);
        assert_eq!(automation_codes(&v), ["protocol.quic_fingerprint"]);
        let found = &v.reasons[0];
        assert!(found.starts_with(QUIC_TEMPLATE), "{found}");
        assert!(found.contains("QUIC Initial violated"), "{found}");
        // A rendered page with an agreeing worker: still automation, never
        // collapsed into interception.
        let v = merge(s.clone(), Some(&agreeing_windows_chrome()), true);
        assert_eq!(v.score, 45, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["protocol.quic_fingerprint"]);
        assert_eq!(automation_codes(&v), ["protocol.quic_fingerprint"]);
        // A weaker part is dropped beside the semantic finding.
        s.quic_stack = Some((30, QUIC_NO_VERSION_LIST.into()));
        let v = merge(s.clone(), None, true);
        assert_eq!(v.score, 35, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["protocol.quic_initial"]);
        assert!(
            !v.reasons[0].contains("transport parameters"),
            "{:?}",
            v.reasons
        );
        s.quic_initial_valid = Some(true);
        s.tls_semantic_issues = crate::tls_fp::ISSUE_DUPLICATE_EXTENSION;
        let v = merge(s, None, true);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["protocol.tls_fingerprint"]);
        assert!(
            !v.reasons[0].contains("transport parameters"),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn v21_lets_a_sorted_quic_hello_outweigh_a_semantic_finding_too() {
        // `merge`'s precedence in v21: the semantic finding replaces the
        // stack, a stronger QUIC part raises it (never collapsed), a weaker
        // one is dropped.
        let worker = crate::fp_v21::ClientObserved {
            media_codecs_worker: "110101".into(),
            ..Default::default()
        };
        for (quic, semantic, points, code) in [
            ((45, QUIC_TEMPLATE), 35, 45, "protocol.quic_fingerprint"),
            ((30, QUIC_NO_VERSION_LIST), 35, 35, "protocol.quic_initial"),
            (
                (30, QUIC_NO_VERSION_LIST),
                30,
                30,
                "protocol.tls_fingerprint",
            ),
        ] {
            let mut s = over_h3(server("WINDOWS_OK", CHROME), None);
            let mut so = crate::fp_v21::ServerObserved {
                user_agent: Some(CHROME.into()),
                protocol: "h3".into(),
                ja4: s.ja4.clone(),
                alpn: s.tls_alpn.clone(),
                quic_stack: Some((quic.0, quic.1.into())),
                decoys_rendered: true,
                ..Default::default()
            };
            s.quic_stack = so.quic_stack.clone();
            if semantic == 35 {
                (s.quic_initial_valid, so.quic_initial_valid) = (Some(false), Some(false));
            } else {
                s.tls_semantic_issues = crate::tls_fp::ISSUE_DUPLICATE_EXTENSION;
                so.tls_semantic_issues = s.tls_semantic_issues;
            }
            let me = merge(s, Some(&agreeing_windows_chrome()), true);
            let v21 = crate::fp_v21::score(&so, &worker);
            assert_eq!(me.score, points, "{:?}", me.reasons);
            assert_eq!(v21.protocol_mismatch_score, points, "{:?}", v21.reasons);
            assert_eq!(automation_codes(&me), [code]);
            let v21_codes: Vec<_> = v21.signals.iter().map(|x| x.code).collect();
            assert_eq!(v21_codes, [code], "{:?}", v21.reasons);
            let raised = points > semantic;
            for reason in [&me.reasons[0], &v21.reasons[0]] {
                assert_eq!(reason.starts_with(quic.1), raised, "{reason}");
                assert_eq!(reason.contains(quic.1), raised, "{reason}");
            }
        }
    }

    #[test]
    fn interception_in_the_quic_layers_confirms_a_clamp_alike_in_both_scorers() {
        // A sorted QUIC hello behind a page that rendered, over a clamped MSS:
        // beside the UA's own OS in the SYN (a `*_VPN` label, or a reduced MTU
        // under a SYN of the UA's OS) neither scorer confirms the tunnel
        // (`quic_only_interception`); beside another OS's SYN, the
        // interceptor's own, both do.
        let worker = crate::fp_v21::ClientObserved {
            media_codecs_worker: "110101".into(),
            ..Default::default()
        };
        let tunnel = |reasons: &[String]| -> Vec<String> {
            reasons
                .iter()
                .filter(|r| {
                    matches!(
                        detection_signal(r).code,
                        "network.vpn_proxy" | "network.mtu"
                    )
                })
                .cloned()
                .collect()
        };
        for (label, confirmed) in [
            ("WINDOWS_VPN", false),
            ("WINDOWS_OK", false),
            ("UNIX_OK", true),
        ] {
            let mut s = over_h3(server(label, CHROME), None);
            let (mtu, reduced) = mtu_from_mss(1300, s.ip.parse().unwrap());
            assert!(reduced);
            (s.mss, s.mtu, s.mtu_reduced) = (Some(1300), Some(mtu), true);
            s.quic_stack = Some((45, QUIC_TEMPLATE.into()));
            let so = crate::fp_v21::ServerObserved {
                ip: s.ip.clone(),
                geo_bucket: s.geo_cc.clone(),
                user_agent: Some(CHROME.into()),
                protocol: "h3".into(),
                ja4: s.ja4.clone(),
                alpn: s.tls_alpn.clone(),
                quic_stack: s.quic_stack.clone(),
                decoys_rendered: true,
                p0f_label: Some(label),
                mss: Some(1300),
                mss_exact: true,
                fp_exact: true,
                ..Default::default()
            };
            let me = merge(s, Some(&agreeing_windows_chrome()), true);
            let v21 = crate::fp_v21::score(&so, &worker);
            for (scorer, reasons, signals) in [
                ("/me", &me.reasons, &me.signals),
                ("v21", &v21.reasons, &v21.signals),
            ] {
                assert!(
                    signals.iter().any(|x| x.code == "network.interception"),
                    "{label} {scorer}: {reasons:?}"
                );
                assert_eq!(
                    !tunnel(reasons).is_empty(),
                    confirmed,
                    "{label} {scorer}: {reasons:?}"
                );
            }
            assert_eq!(tunnel(&me.reasons), tunnel(&v21.reasons), "{label}");
        }
    }

    #[test]
    fn a_template_quic_hello_under_a_rendered_page_is_interception() {
        // A clamped MSS (an MSS-only VPN label) beside it: no tunnel
        // (interception corroborates only beside a SYN that mismatches the UA's
        // OS, and a *_VPN SYN is the UA's). This does not pin
        // `quic_only_interception`: no MSS-only input reaches it.
        let mut s = over_h3(server("WINDOWS_VPN", CHROME), None);
        s.quic_stack = Some((45, QUIC_TEMPLATE.into()));
        let c = agreeing_windows_chrome();
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(v.score, 1, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["network.interception"]);
        // Beside another automation finding there is no collapse: the part
        // keeps its 45.
        s.fetch_metadata_missing = true;
        let v = merge(s, Some(&c), true);
        assert_eq!(v.score, 55, "{:?}", v.reasons);
        assert_eq!(
            automation_codes(&v),
            ["protocol.quic_fingerprint", "protocol.fetch_metadata"]
        );
    }

    #[test]
    fn missing_os_fingerprint_is_coverage_not_a_finding() {
        // Every QUIC visit lacks a SYN; the UI drops `coverage`, so this must not
        // fall through to `unclassified` and render as a risk on clean h3 users.
        let sig = detection_signal("OS fingerprint not captured");
        assert_eq!(
            (sig.code, sig.category),
            ("coverage.os_fingerprint_missing", "coverage")
        );
    }

    #[test]
    fn omitted_client_fields_are_neutral() {
        let s = server("WINDOWS_OK", CHROME);
        let (delta, reasons) = score_client(&ClientSignals::default(), &s);
        assert_eq!(
            delta, 0,
            "missing JSON fields must not fabricate risk: {reasons:?}"
        );
        assert!(reasons.is_empty());
    }

    #[test]
    fn android_linux_platform_pair_is_compatible() {
        let ua = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 Chrome/143.0 Mobile Safari/537.36";
        let s = server("UNIX_OK", ua);
        let mut c = ClientSignals {
            ua: Some(ua.into()),
            ..Default::default()
        };
        c.js.reported = true;
        c.js.platform = Some("Linux armv8l".into());
        c.js.ua_data_platform = Some("Android".into());
        c.js.languages = vec!["en-US".into()];
        c.js.language = Some("en-US".into());
        c.js.hardware_concurrency = 8;
        let (_delta, reasons) = score_client(&c, &s);
        assert!(
            !reasons.iter().any(|r| r.contains("Platform")),
            "{reasons:?}"
        );
    }

    #[test]
    fn empty_plugin_surface_is_a_desktop_only_tell() {
        const PLUGIN_RULE: &str = "No plugins and no PDF viewer";
        let android = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Mobile Safari/537.36";
        let desktop_mode = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36";
        // The probe sends its `no_plugins` hint for any UA without "Android".
        let found = |ua: &str, platform: &str, uach: Option<&str>, hints: &[&str]| {
            let mut s = server("UNIX_OK", ua);
            s.expected_h3 = true;
            let mut c = real_browser_client();
            c.ua = Some(ua.into());
            c.js.platform = Some(platform.into());
            c.js.ua_data_platform = uach.map(Into::into);
            c.js.plugins = 0;
            c.js.pdf_viewer_enabled = Some(false);
            c.js.headless_hints = hints.iter().map(|h| h.to_string()).collect();
            client_findings(&c, &s)
        };
        let plugin_rule = |found: &[(u32, Vec<String>)]| {
            found
                .iter()
                .any(|(_, r)| r.iter().any(|r| r.contains(PLUGIN_RULE)))
        };
        let hint = |found: &[(u32, Vec<String>)]| {
            found
                .iter()
                .any(|(_, r)| r.iter().any(|r| r.contains("no_plugins")))
        };
        let shell = ["no_plugins", "missing_chrome_obj"];
        // Android Chrome exposes no plugins and no PDF viewer by design.
        let found_android = found(
            android,
            "Linux armv8l",
            Some("Android"),
            &["missing_chrome_obj"],
        );
        assert!(!plugin_rule(&found_android), "{found_android:?}");
        // "Request desktop site" swaps the UA but keeps the ARM platform: the
        // rule stays off, and the probe's hint, which reads only the UA, adds
        // nothing with no other tell beside it.
        let found_desktop_mode = found(desktop_mode, "Linux aarch64", None, &["no_plugins"]);
        assert!(
            !plugin_rule(&found_desktop_mode) && !hint(&found_desktop_mode),
            "{found_desktop_mode:?}"
        );
        // An arm64 headless shell (Docker on Apple silicon, Graviton) reports
        // the same platform under a reduced x86_64 UA, without touch points:
        // beside its missing `window.chrome` the hint keeps its 8.
        let found_arm_shell = found(desktop_mode, "Linux aarch64", None, &shell);
        assert!(!plugin_rule(&found_arm_shell), "{found_arm_shell:?}");
        assert!(
            found_arm_shell.contains(&(
                16,
                vec!["Headless hints: no_plugins, missing_chrome_obj".to_owned()]
            )),
            "{found_arm_shell:?}"
        );
        // A desktop Chrome with the same empty surface is still flagged.
        let found_desktop = found(CHROME, "Win32", Some("Windows"), &shell);
        assert!(plugin_rule(&found_desktop), "{found_desktop:?}");
    }

    #[test]
    fn an_empty_plugin_surface_counts_only_beside_a_headless_tell() {
        // Chrome 155 and Edge set to download PDFs (the setting, the
        // AlwaysOpenPdfExternally policy) and Firefox 158 with pdf.js off
        // report no plugins and no viewer, as the headless shell does; the
        // probe adds its `no_plugins` hint under a Chrome UA.
        const PLUGIN_RULE: &str = "No plugins and no PDF viewer for a desktop browser UA";
        let found = |ua: &str, tweak: &dyn Fn(&mut ClientSignals)| {
            let mut c = real_browser_client();
            c.ua = Some(ua.into());
            c.js.platform = Some("Win32".into());
            c.js.plugins = 0;
            c.js.pdf_viewer_enabled = Some(false);
            if ua.contains("Chrome/") {
                c.js.headless_hints = vec!["no_plugins".into()];
            }
            tweak(&mut c);
            client_findings(&c, &server("WINDOWS_OK", ua))
        };
        let plugin_points = |found: &[(u32, Vec<String>)]| -> u32 {
            found
                .iter()
                .filter(|(_, r)| {
                    r.iter()
                        .any(|r| r == PLUGIN_RULE || r.contains("no_plugins"))
                })
                .map(|(p, _)| p)
                .sum()
        };
        let quiet =
            |found: &[(u32, Vec<String>)]| found.iter().all(|(p, r)| *p == 0 && r.is_empty());
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
        for ua in [CHROME, EDGE_WINDOWS, firefox] {
            let found = found(ua, &|_: &mut ClientSignals| {});
            assert!(quiet(&found), "{ua}: {found:?}");
        }
        // Each tell the shell shows brings the rule back, with its 8.
        let tells: [(&str, &dyn Fn(&mut ClientSignals)); 7] = [
            ("webdriver", &|c: &mut ClientSignals| c.js.webdriver = true),
            ("driver property", &|c: &mut ClientSignals| {
                c.js.automation_props = vec!["cdc_doc_prop".into()]
            }),
            ("notification state", &|c: &mut ClientSignals| {
                c.js.permission_anomaly = true
            }),
            ("no window.chrome", &|c: &mut ClientSignals| {
                c.js.headless_hints.push("missing_chrome_obj".into())
            }),
            ("HeadlessChrome UA in the page", &|c: &mut ClientSignals| {
                c.js.headless_hints.push("headless_ua".into())
            }),
            ("no languages", &|c: &mut ClientSignals| {
                c.js.languages.clear();
                c.js.language = None
            }),
            ("no cores", &|c: &mut ClientSignals| {
                c.js.hardware_concurrency = 0
            }),
        ];
        for (tell, tweak) in tells {
            let found = found(CHROME, tweak);
            assert!(
                found.contains(&(8, vec![PLUGIN_RULE.to_owned()])),
                "{tell}: {found:?}"
            );
            assert_eq!(plugin_points(&found), 8, "{tell}: {found:?}");
        }
        // A rendering fact is none: SwiftShader (a VDI image), WARP.
        for renderer in [SWIFTSHADER_GL, WARP_GL] {
            let found = found(CHROME, &|c: &mut ClientSignals| {
                c.webgl = gl("Google Inc.", renderer, HARDWARE_LIMITS)
            });
            assert_eq!(plugin_points(&found), 0, "{renderer}: {found:?}");
        }
        // The probe's hint alone (no viewer state, as before Chromium 94)
        // follows the rule: nothing alone, one more hint beside another.
        let found_hint = |viewer: Option<bool>, hints: &[&str]| {
            found(CHROME, &|c: &mut ClientSignals| {
                c.js.pdf_viewer_enabled = viewer;
                c.js.headless_hints = hints.iter().map(|h| h.to_string()).collect();
            })
        };
        let found = found_hint(None, &["no_plugins"]);
        assert!(quiet(&found), "{found:?}");
        let found = found_hint(None, &["no_plugins", "missing_chrome_obj"]);
        assert!(
            found.contains(&(
                16,
                vec!["Headless hints: no_plugins, missing_chrome_obj".to_owned()]
            )),
            "{found:?}"
        );
        // A viewer without its plugins is no setting: Blink derives both from
        // one fact, so only a script (pdfViewerEnabled forced to true) shows
        // it, and the hint counts alone.
        let found = found_hint(Some(true), &["no_plugins"]);
        assert!(
            found.contains(&(8, vec!["Headless hints: no_plugins".to_owned()])),
            "{found:?}"
        );
        assert_eq!(plugin_points(&found), 8, "{found:?}");
    }

    #[test]
    fn client_and_http_user_agent_mismatch_is_detected() {
        let s = server("WINDOWS_OK", CHROME);
        let c = ClientSignals {
            ua: Some("Mozilla/5.0 Firefox/145.0".into()),
            ..Default::default()
        };
        let (delta, reasons) = score_client(&c, &s);
        assert_eq!(delta, 18);
        assert!(reasons.iter().any(|r| r.contains("HTTP User-Agent")));
    }

    #[test]
    fn mtu_derivation_respects_ip_family() {
        assert_eq!(
            mtu_from_mss(1460, "203.0.113.1".parse().unwrap()),
            (1500, false)
        );
        assert_eq!(
            mtu_from_mss(1440, "2001:db8::1".parse().unwrap()),
            (1500, false)
        );
        assert_eq!(
            mtu_from_mss(1380, "2001:db8::1".parse().unwrap()),
            (1440, true)
        );
        assert_eq!(
            mtu_from_mss(1400, "2001:db8::1".parse().unwrap()),
            (1460, false)
        );
        assert_eq!(
            mtu_from_mss(1400, "203.0.113.1".parse().unwrap()),
            (1440, true)
        );
        assert!(!mtu_from_mss(0, "2001:db8::1".parse().unwrap()).1);
    }

    #[test]
    fn webdriver_is_strong() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = ClientSignals::default();
        c.js.webdriver = true;
        let v = merge(s, Some(&c), false);
        assert!(v.score >= 40);
        assert!(v.reasons.iter().any(|r| r.contains("webdriver")));
    }

    #[test]
    fn webrtc_public_ip_mismatch_flags_vpn() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = ClientSignals::default();
        c.webrtc.supported = true;
        c.webrtc.public_ips = vec!["8.8.8.8".into()]; // differs from connection IP
        c.webrtc.srflx_candidates = vec!["8.8.8.8".into()];
        let v = merge(s, Some(&c), false);
        assert!(v.reasons.iter().any(|r| r.contains("VPN/proxy split")));
        assert!(v.anonymity >= 25);
    }

    #[test]
    fn webrtc_cross_family_is_neutral_and_host_mismatch_is_weak() {
        // Connected over IPv4 while WebRTC exposes native IPv6 is ordinary
        // dual-stack behavior and must remain neutral.
        let mut s = server("WINDOWS_OK", CHROME);
        s.ip = "203.0.113.10".into();
        // Baseline (no WebRTC leak) isolates the WebRTC contribution from the other
        // default-client signals score_client also sums.
        let base = score_client(&ClientSignals::default(), &s).0;
        let mut c = ClientSignals::default();
        c.webrtc.supported = true;
        c.webrtc.public_ips = vec!["2001:db8::1234".into()];
        let (d, r) = score_client(&c, &s);
        assert!(r.is_empty(), "{:?}", r);
        assert!(!r.iter().any(|x| x.contains("VPN/proxy split")));
        assert_eq!(d - base, 0);
        // A host-only same-family mismatch is weak until STUN confirms it.
        let mut c2 = ClientSignals::default();
        c2.webrtc.public_ips = vec!["198.51.100.7".into()];
        let (d2, r2) = score_client(&c2, &s);
        assert!(r2.iter().any(|x| x.contains("multi-homed")));
        assert_eq!(d2 - base, 8);
    }

    #[test]
    fn ts_freq_penalty_only_impossible_and_reliable() {
        let mut s = server("UNIX_OK", CHROME);
        s.rtt_ms = Some(80.0); // reliable measurement window
        s.tcp_clock_hz = Some(1000); // real Linux/macOS clock → clean
        assert_eq!(ts_freq_penalty(&s).0, 0);
        s.tcp_clock_hz = Some(9000); // impossible → flagged
        assert_eq!(ts_freq_penalty(&s).0, 6);
        // Same impossible value but a low RTT (unreliable derivation) → suppressed.
        s.rtt_ms = Some(5.0);
        assert_eq!(ts_freq_penalty(&s).0, 0);
        // Absent timestamp → fail-open.
        s.rtt_ms = Some(80.0);
        s.tcp_clock_hz = None;
        assert_eq!(ts_freq_penalty(&s).0, 0);
    }

    #[test]
    fn webrtc_split_reads_a_bounded_number_of_addresses() {
        // Both lists are client text as long as the body allows, and the v21
        // observation takes 128 KiB without a page token: 6500 addresses of
        // each kind, about that body. None is reflexive, so without the limit
        // every public address is compared with every reflexive one (over a
        // second in a release build).
        let udp = UdpEgress {
            conn: "203.0.113.10".into(),
            ..Default::default()
        };
        let many = |ip: &str| vec![ip.to_owned(); 6_500];
        let body = serde_json::json!({
            "webrtc_public_ips": many("8.8.8.8"),
            "webrtc_srflx": many("9.9.9.9"),
        })
        .to_string();
        assert!(
            (120 * 1024..=128 * 1024).contains(&body.len()),
            "{}",
            body.len()
        );
        let (public, reflexive) = (many("8.8.8.8"), many("9.9.9.9"));
        let started = std::time::Instant::now();
        let found = webrtc_split(&udp, &public, &reflexive);
        let took = started.elapsed();
        assert_eq!(found.map(|(points, _)| points), Some(8));
        assert!(took < std::time::Duration::from_millis(100), "{took:?}");
        // A reflexive match past the addresses read is not read; within
        // them it is the split.
        let mut srflx = many("9.9.9.9");
        srflx[WEBRTC_ADDRESSES_READ] = "8.8.8.8".into();
        let points = |public: &[String], srflx: &[String]| {
            webrtc_split(&udp, public, srflx).map(|(points, _)| points)
        };
        assert_eq!(points(&many("8.8.8.8"), &srflx), Some(8));
        srflx[WEBRTC_ADDRESSES_READ - 1] = "8.8.8.8".into();
        assert_eq!(points(&many("8.8.8.8"), &srflx), Some(25));
        // So is a public address past them.
        let mut public = many("203.0.113.10");
        public[WEBRTC_ADDRESSES_READ] = "8.8.8.8".into();
        assert_eq!(points(&public, &srflx), None);
        public[WEBRTC_ADDRESSES_READ - 1] = "8.8.8.8".into();
        assert_eq!(points(&public, &srflx), Some(25));
    }

    #[test]
    fn webrtc_same_ip_is_not_a_split() {
        // With the connection IP stored canonically (no `::ffff:`), a client
        // whose WebRTC-leaked public IP equals its connection IP must NOT be
        // flagged.
        let mut s = server("WINDOWS_OK", CHROME);
        s.ip = "203.0.113.10".into();
        let mut c = ClientSignals::default();
        c.webrtc.supported = true;
        c.webrtc.public_ips = vec!["203.0.113.10".into()]; // == connection IP
        let v = merge(s, Some(&c), false);
        assert!(
            !v.reasons.iter().any(|r| r.contains("VPN/proxy split")),
            "reasons: {:?}",
            v.reasons
        );
    }

    #[test]
    fn webrtc_addresses_beside_the_own_udp_egress_do_not_confirm_a_clamped_mss() {
        // A phone on a mobile carrier: MSS 1360, a WebRTC address the server
        // never saw, and its UDP at the TURN endpoint from the connection's own
        // address.
        let mut s = server("UNIX_VPN", CHROME_ANDROID);
        s.mss = Some(1360);
        s.mtu = Some(1400);
        s.mtu_reduced = true;
        s.udp_egress = Some(s.ip.clone());
        let rtc = |address: &str, srflx: bool| {
            let mut c = ClientSignals::default();
            c.webrtc.supported = true;
            c.webrtc.public_ips = vec![address.into()];
            if srflx {
                c.webrtc.srflx_candidates = vec![address.into()];
            }
            c
        };
        let anonymity = |s: &ServerSignals, c: &ClientSignals| {
            let v = merge(s.clone(), Some(c), true);
            let codes: Vec<_> = v
                .signals
                .iter()
                .filter(|x| x.axis == Axis::Anonymity)
                .map(|x| x.code)
                .collect();
            (v.anonymity, codes, v.anonymity_flags)
        };
        let none = (0, vec![], vec![]);
        // The mobile interface's RFC 6598 address (a browser without mDNS
        // host names), or a 464XLAT CLAT's 192.0.0.4: no address on the
        // internet at all.
        for address in ["100.64.5.6", "192.0.0.4"] {
            assert_eq!(anonymity(&s, &rtc(address, false)), none, "{address}");
        }
        // Another public address on the device, or a reflexive one from another
        // STUN server: weak, and no VPN.
        let weak = (8, vec!["network.webrtc_split"], vec!["WebRTC address"]);
        let signal = detection_signal(WEBRTC_OWN_UDP_REASON);
        assert_eq!(
            (signal.code, signal.axis),
            ("network.webrtc_split", Axis::Anonymity)
        );
        for srflx in [false, true] {
            assert_eq!(anonymity(&s, &rtc("25.10.20.30", srflx)), weak, "{srflx}");
        }
        // Without the endpoint's observation both tiers stand and confirm
        // the clamped MSS; an RFC 6598 or CLAT address is still none.
        let observed = s.clone();
        let mut s = observed.clone();
        s.udp_egress = None;
        for address in ["100.64.5.6", "192.0.0.4"] {
            assert_eq!(anonymity(&s, &rtc(address, true)), none, "{address}");
        }
        for srflx in [false, true] {
            let (points, codes, _) = anonymity(&s, &rtc("25.10.20.30", srflx));
            assert!(codes.contains(&"network.vpn_proxy"), "{srflx} {codes:?}");
            assert!(points >= if srflx { 25 } else { 8 }, "{srflx} {points}");
        }
        // Over IPv6 there is no carrier NAT: another /64 beside the own UDP
        // egress, such as the native address beside a VPN exit, stays the
        // multi-homed tier and confirms the clamp.
        let mut s = observed.clone();
        s.ip = "2a02:8100:1:2::10".into();
        s.udp_egress = Some(s.ip.clone());
        let (_, codes, flags) = anonymity(&s, &rtc("2a00:1450:4001:81c::5", false));
        assert!(codes.contains(&"network.webrtc_split"), "{codes:?}");
        assert!(codes.contains(&"network.vpn_proxy"), "{codes:?}");
        assert!(flags.contains(&"UDP leak"), "{flags:?}");
        assert!(!flags.contains(&"WebRTC address"), "{flags:?}");
        // The UDP from another public address of the connection's network
        // (one carrier's NAT pools): the same, and that address is no finding.
        let mut s = observed;
        s.ip = "81.2.69.160".into();
        s.udp_egress = Some("81.2.69.170".into());
        s.udp_egress_same_network = true;
        assert_eq!(anonymity(&s, &rtc("25.10.20.30", true)), weak);
        assert_eq!(anonymity(&s, &rtc("81.2.69.170", true)), none);
        // Out of the connection's network the endpoint's split keeps its full
        // weight, and so does the reflexive tier beside it.
        s.udp_egress_same_network = false;
        for address in ["25.10.20.30", "81.2.69.170"] {
            let v = merge(s.clone(), Some(&rtc(address, true)), true);
            let codes: Vec<_> = v.signals.iter().map(|x| x.code).collect();
            assert!(codes.contains(&"network.udp_egress"), "{codes:?}");
            assert!(codes.contains(&"network.vpn_proxy"), "{codes:?}");
            assert!(
                v.signals.iter().any(|x| x.code == "network.webrtc_split"
                    && x.message.starts_with("WebRTC server-reflexive IP")),
                "{:?}",
                v.signals
            );
            assert!(v.anonymity >= 25, "{}", v.anonymity);
            assert!(
                v.anonymity_flags.contains(&"UDP leak"),
                "{:?}",
                v.anonymity_flags
            );
            assert!(
                !v.anonymity_flags.contains(&"WebRTC address"),
                "{:?}",
                v.anonymity_flags
            );
        }
    }

    #[test]
    fn tls_version_downgrade_flags_browser_only() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.ja4_exact = true;
        // Browser UA topping out at TLS 1.2 → downgrade tell.
        s.ja4 = Some("t12d1516h2_deadbeef0000_cafef00d0000".into());
        assert_eq!(version_rule(&s).0, 12);
        // TLS 1.3 is clean.
        s.ja4 = Some("t13d1516h2_deadbeef0000_cafef00d0000".into());
        assert_eq!(version_rule(&s).0, 0);
        // A per-IP fallback JA4 (not exact) never fires.
        s.ja4 = Some("t12d1516h2_deadbeef0000_cafef00d0000".into());
        s.ja4_exact = false;
        assert_eq!(version_rule(&s).0, 0);
        // A non-browser UA is never expected to speak TLS 1.3, so it stays silent.
        let mut s2 = server("UNIX_OK", "curl/8.5.0");
        s2.ja4_exact = true;
        s2.ja4 = Some("t12d2708h2_a2460661a67a_eed5f1524d5c".into());
        assert_eq!(version_rule(&s2).0, 0);
    }

    #[test]
    fn tls_version_does_not_double_count_with_grease() {
        // A non-GREASE browser ClientHello at TLS 1.2 must be scored by the
        // GREASE rule OR the version rule, never both (they are the same "not a
        // real browser TLS stack" conclusion).
        let mut s = server("WINDOWS_OK", CHROME);
        s.ja4_exact = true;
        s.tls_grease = Some(false); // GREASE absent → tls_penalty fires (+20)
        s.ja4 = Some("t12d1516h2_deadbeef0000_cafef00d0000".into());
        let v = merge(s, None, false);
        assert!(
            v.reasons.iter().any(|r| r.contains("no GREASE")),
            "{:?}",
            v.reasons
        );
        assert!(
            !v.reasons.iter().any(|r| r.contains("max version < 1.3")),
            "version penalty must be suppressed when GREASE already fired: {:?}",
            v.reasons
        );
        // But a GREASE-PRESENT hello that still tops out below 1.3 (a downgrade the
        // GREASE check misses) is caught by the fallback.
        let mut s2 = server("WINDOWS_OK", CHROME);
        s2.ja4_exact = true;
        s2.tls_grease = Some(true);
        s2.ja4 = Some("t12d1516h2_deadbeef0000_cafef00d0000".into());
        let v2 = merge(s2, None, false);
        assert!(
            v2.reasons.iter().any(|r| r.contains("max version < 1.3")),
            "{:?}",
            v2.reasons
        );
    }

    #[test]
    fn reduced_mtu_needs_independent_tunnel_evidence() {
        // A 5G phone on a carrier that clamps MSS for its own GTP tunnel: the
        // MTU is a fact about the path, not a finding.
        let mut s = server("WINDOWS_OK", CHROME);
        s.mss = Some(1400);
        s.mtu = Some(1440);
        s.mtu_reduced = true;
        let v = merge(s.clone(), None, false);
        assert!(
            !v.reasons.iter().any(|r| r.contains("MTU")),
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.anonymity), (1, 0));
        // "No QUIC" says nothing about encapsulation and does not corroborate.
        s.h3_seen = false;
        let v = merge(s.clone(), None, true);
        assert!(
            !v.reasons.iter().any(|r| r.contains("MTU")),
            "{:?}",
            v.reasons
        );
        // A hosting-network exit does.
        s.datacenter = true;
        let v = merge(s, None, false);
        assert!(v.reasons.iter().any(|r| r.contains("Reduced path MTU")));
        assert!(
            v.anonymity_flags.contains(&"reduced MTU"),
            "{:?}",
            v.anonymity_flags
        );
    }

    #[test]
    fn a_roaming_detour_does_not_confirm_an_mss_vpn_label() {
        // A UAE SIM roaming in Czechia: home-routed, so the
        // SYN carries MSS 1380 and the RTT a detour. Both come from the
        // carrier's tunnel; neither says VPN.
        const ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36";
        let mut s = server("UNIX_VPN", ANDROID);
        s.mss = Some(1380);
        s.mtu = Some(1420);
        s.mtu_reduced = true;
        s.geo_cc = Some("AE".into());
        s.geo_delta = 25;
        s.geo_reason = "RTT above allowed geo range (tunnel/detour likely)".into();
        let v = merge(s.clone(), None, false);
        let codes: Vec<_> = v.signals.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"network.geo_rtt"), "{codes:?}");
        assert!(!codes.contains(&"network.vpn_proxy"), "{codes:?}");
        assert!(
            !v.anonymity_flags.contains(&"VPN"),
            "{:?}",
            v.anonymity_flags
        );
        // The same SYN from a hosting exit is a VPN, and MSS 1380 earns
        // nothing over any other clamp.
        s.datacenter = true;
        let v = merge(s.clone(), None, false);
        assert!(
            v.anonymity_flags.contains(&"VPN"),
            "{:?}",
            v.anonymity_flags
        );
        s.mss = Some(1360);
        s.mtu = Some(1400);
        let other = merge(s, None, false);
        assert_eq!(
            (v.anonymity, &v.anonymity_flags),
            (other.anonymity, &other.anonymity_flags)
        );
    }

    #[test]
    fn vpn_label_does_not_double_count_mtu() {
        let mut s = server("WINDOWS_VPN", CHROME);
        s.mtu_reduced = true; // already a VPN label
        let (d, _) = mtu_penalty(s.mtu_reduced, &s.final_label);
        assert_eq!(d, 0);
    }

    #[test]
    fn h3_penalty_only_when_enforced_and_no_h3_fingerprint() {
        let s = server("WINDOWS_OK", CHROME); // h3_seen = true (produced an h3 fp)
        // Not enforced (home-page render) -> never fires.
        assert_eq!(h3_penalty(&s, false).0, 0);
        // Enforced but the client HAS produced an h3 fingerprint -> no penalty.
        assert_eq!(h3_penalty(&s, true).0, 0);
        // Enforced + browser UA that never produced an h3 handshake -> fires.
        let mut s2 = server("WINDOWS_OK", CHROME);
        s2.h3_seen = false;
        assert_eq!(h3_penalty(&s2, true), (8, NO_H3_REASON));
        // Softer wording, same code, axis, group and flag: a word an earlier
        // `detection_signal` branch matches would move it.
        let signal = detection_signal(NO_H3_REASON);
        assert_eq!(
            (signal.code, signal.category, signal.axis),
            ("protocol.http3", "protocol", Axis::Anonymity)
        );
        assert_eq!(group_of(signal.code), Some(Group::Tunnel));
        assert_eq!(anonymity_flag(signal.code, NO_H3_REASON), Some("no QUIC"));

        // Per-request positive proof: the /me request itself arrived over h3.
        // Even if the IP map hasn't recorded h3_seen yet, an h3 /me is a genuine
        // upgrade and must clear the penalty.
        let mut s3 = server("WINDOWS_OK", CHROME);
        s3.h3_seen = false;
        s3.protocol = "h3";
        assert_eq!(h3_penalty(&s3, true).0, 0);

        // A non-browser UA is never expected to use h3, so the rule stays silent.
        let mut s4 = server("UNIX_OK", "curl/8.5.0");
        s4.h3_seen = false;
        s4.protocol = "h2";
        assert_eq!(h3_penalty(&s4, true).0, 0);
    }

    #[test]
    fn proxy_near_the_server_is_anonymity_and_never_blocks() {
        // geo floor + datacenter + nearby exit: one fact (a proxy next to the
        // server), reported as anonymity and never summed into block range.
        let mut s = server("WINDOWS_OK", CHROME);
        s.datacenter = true; // 25
        s.geo_delta = 40;
        s.geo_reason = "RTT too fast for geo".into();
        s.hops = Some(2); // 12 (helper sets fp_exact = true)
        let v = merge(s, None, true);
        assert_eq!((v.score, v.action), (1, "clean"), "{:?}", v.reasons);
        assert_eq!(v.anonymity, 65, "RTT 40 + tunnel max(25, 12)");
        assert_eq!(v.site_risk.government, 51);
        assert_eq!(v.site_risk.financial, 51);
    }

    #[test]
    fn single_modality_cluster_downgrades_block_to_challenge() {
        // Automation evidence from the network layer only (spoofed OS + non-
        // browser TLS) reaching block range is downgraded to challenge.
        let mut s = server("LINUX_OK", CHROME); // OS mismatch, 70
        s.tls_grease = Some(false); // 20
        let v = merge(s, None, true);
        assert!(v.score >= 76, "score {}", v.score);
        assert_eq!(
            v.action, "challenge",
            "net-only cluster must not hard-block"
        );
        // The decision log sees why: one modality, and the gate fired.
        assert!(v.gated);
        assert_eq!(v.modalities, [("net", 90)]);
        // Neither field reaches the API.
        let json = serde_json::to_value(&v).unwrap();
        assert!(json.get("modalities").is_none() && json.get("gated").is_none());

        let clean = merge(server("WINDOWS_OK", CHROME), None, true);
        assert_eq!(clean.action, "clean", "{:?}", clean.reasons);
        assert!(!clean.gated);
        assert!(clean.modalities.is_empty(), "{:?}", clean.modalities);
    }

    #[test]
    fn a_client_cluster_logs_the_points_the_score_counts() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.honeypot_loaded = 0;
        let mut c = ClientSignals::default();
        c.js.webdriver = true;
        c.js.automation_props = vec!["cdc_win_prop".into()];
        c.js.headless_hints = vec!["no_plugins".into(), "headless_ua".into()];
        let v = merge(s, Some(&c), true);
        let client: u32 = client_findings(&c, &v.server).iter().map(|(p, _)| p).sum();
        assert!(client > 70, "{client}");
        let client_mod = v.modalities.iter().find(|(m, _)| *m == "client");
        assert_eq!(client_mod, Some(&("client", 70)), "{:?}", v.modalities);
        assert!(
            v.modalities.iter().any(|(m, _)| *m == "honeypot"),
            "{:?}",
            v.modalities
        );
        assert_eq!(v.action, "block");
        assert!(!v.gated);
    }

    #[test]
    fn action_rank_matches_the_homepage_scale() {
        for (action, rank) in [
            ("clean", 0),
            ("allow", 0),
            ("observe", 1),
            ("allow_log", 1),
            ("challenge", 2),
            ("block", 3),
            ("review_block", 3),
            ("unknown", 2),
        ] {
            assert_eq!(action_rank(action), rank, "{action}");
        }
    }

    #[test]
    fn crafted_scanner_signal_still_blocks() {
        // A structurally crafted scanner SYN is decisive without a catalogue.
        let mut s = server("BOT_SCANNER", CHROME);
        s.datacenter = true; // asn +25
        s.geo_delta = 40;
        s.geo_reason = "RTT too fast for geo".into();
        s.hops = Some(2); // +12
        let v = merge(s, None, true);
        assert!(v.score >= 76, "score {}", v.score);
        assert_eq!(v.action, "block", "crafted scanner is decisive");
        // Net-only automation evidence of the same strength without the crafted
        // SYN is downgraded to challenge.
        let mut s2 = server("LINUX_OK", CHROME); // OS mismatch, 70
        s2.tls_grease = Some(false); // 20
        let v2 = merge(s2, None, true);
        assert!(v2.score >= 76, "score {}", v2.score);
        assert_eq!(v2.action, "challenge", "net-only, no decisive → challenge");
    }

    #[test]
    fn sparse_syn_alone_is_not_decisive() {
        // The scanner shape with one tell (an embedded stack sends it too) is a
        // finding, but not the decisive 95 of a corroborated crafted SYN.
        let with_extras = |label| {
            let mut s = server(label, CHROME);
            s.tls_grease = Some(false); // 20
            merge(s, None, true)
        };
        let scanner = with_extras("BOT_SCANNER");
        assert_eq!(scanner.action, "block");
        let sparse = with_extras("SPARSE_SYN");
        assert_eq!(sparse.action, "challenge", "score {}", sparse.score);
        assert!(sparse.signals.iter().any(|g| g.code == "network.scanner"));
        // Alone it only marks the visit for observation.
        let v = merge(server("SPARSE_SYN", CHROME), None, true);
        assert_eq!(v.action, "observe", "score {}", v.score);
    }

    #[test]
    fn dns_penalty_tiers_are_mutually_exclusive() {
        let mut s = server("WINDOWS_OK", CHROME);
        assert_eq!(dns_penalty(&s).0, 0);
        s.dns_resolver_hosting = true; // same-country hosting resolver
        assert_eq!(dns_penalty(&s).0, 8);
        s.dns_leak = true; // country mismatch dominates (no double-count)
        assert_eq!(dns_penalty(&s).0, 15);
    }

    #[test]
    fn fetch_metadata_missing_flags_browser_ua() {
        const CHROME_79: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36";
        let mut s = server("WINDOWS_OK", CHROME);
        s.fetch_metadata_missing = true;
        assert_eq!(fetch_metadata_penalty(&s).0, 10);
        s.fetch_metadata_missing = false; // present → clean
        assert_eq!(fetch_metadata_penalty(&s).0, 0);

        // What `web_service::fetch_metadata_flags` and, on the page request,
        // `page_fetch_metadata_flags` produce, and the reason each pair is
        // scored with: the shape when one was sent, the contradiction beside
        // the tuple, else the missing tuple.
        let seven = [
            ((true, None), FETCH_METADATA_MISSING_REASON),
            (
                (true, Some(FETCH_METADATA_PARTIAL_REASON)),
                FETCH_METADATA_PARTIAL_REASON,
            ),
            (
                (true, Some(FETCH_METADATA_NAVIGATION_REASON)),
                FETCH_METADATA_NAVIGATION_REASON,
            ),
            (
                (true, Some(FETCH_METADATA_NAVIGATION_POST_REASON)),
                FETCH_METADATA_NAVIGATION_POST_REASON,
            ),
            (
                (true, Some(FETCH_METADATA_OTHER_REASON)),
                FETCH_METADATA_OTHER_REASON,
            ),
            (
                (false, Some(FETCH_USER_OFF_NAVIGATION_REASON)),
                FETCH_USER_OFF_NAVIGATION_REASON,
            ),
            (
                (false, Some(POST_WITHOUT_ORIGIN_REASON)),
                POST_WITHOUT_ORIGIN_REASON,
            ),
        ];
        for ((missing, conflict), reason) in seven {
            let mut s = server("WINDOWS_OK", CHROME);
            s.fetch_metadata_missing = missing;
            s.fetch_metadata_conflict = conflict;
            assert_eq!(fetch_metadata_penalty(&s), (10, reason));
            // Below the gate, and a non-browser UA: nothing.
            for (label, ua) in [("WINDOWS_OK", CHROME_79), ("UNIX_OK", "curl/8.5.0")] {
                let mut s = server(label, ua);
                s.fetch_metadata_missing = missing;
                s.fetch_metadata_conflict = conflict;
                assert_eq!(fetch_metadata_penalty(&s).0, 0, "{ua} {reason}");
            }
            let signal = detection_signal(reason);
            assert_eq!(
                (signal.code, signal.axis),
                ("protocol.fetch_metadata", Axis::Automation),
                "{reason}"
            );
        }
    }

    #[test]
    fn fetch_metadata_is_judged_only_under_uas_that_send_it() {
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.149 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
            "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/130.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0",
            "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:90.0) Gecko/20100101 Firefox/90.0",
            // Old desktop Firefox stays judged: Firefox/78 is a scraper UA.
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:60.0) Gecko/20100101 Firefox/60.0",
            "Mozilla/5.0 (Android 14; Mobile; rv:158.0) Gecko/158.0 Firefox/158.0",
            // Tor Browser.
            "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0) Gecko/20100101 Firefox/91.0 Waterfox/91.4.2",
        ] {
            assert!(fetch_metadata_judged(Some(ua)), "{ua}");
        }
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36",
            "Mozilla/5.0 (Linux; U; Android 10; en-US; RMX2185 Build/QP1A.190711.020) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/78.0.3904.108 UCBrowser/13.4.0.1306 Mobile Safari/537.36",
            // EdgeHTML.
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36 Edge/18.18363",
            "Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.34 Safari/537.36 WebAppManager",
            "Mozilla/5.0 (SMART-TV; Linux; Tizen 4.0) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/2.1 Chrome/56.0.2924.0 TV Safari/537.36",
            "Mozilla/5.0 (Mobile; Nokia_8110_4G; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5",
            "Mozilla/5.0 (Mobile; rv:84.0) Gecko/84.0 Firefox/84.0 KAIOS/3.0",
            // Waterfox Classic, and G2.
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:56.0) Gecko/20100101 Firefox/56.0 Waterfox/56.6.2022.11",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:65.0) Gecko/20100101 Firefox/65.0 Waterfox/56.2.7",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0 Waterfox/78.10.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Goanna/6.7 Firefox/115.0 PaleMoon/35.0.2",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Goanna/6.7 Firefox/115.0 Basilisk/20250220",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0 SeaMonkey/2.53.24",
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Servo/1.0 Firefox/128.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.0.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/x Safari/537.36",
            "curl/8.14.1",
        ] {
            assert!(!fetch_metadata_judged(Some(ua)), "{ua}");
        }
        assert!(!fetch_metadata_judged(None));
    }

    #[test]
    fn an_old_firefox_ua_without_fetch_metadata_keeps_its_challenge() {
        // python-requests or Go with the common scraper UA from a Linux box:
        // no TLS rule judges a Firefox UA below 115 (server()'s hello is
        // Chromium's own), so the missing tuple is what lifts the undecided
        // OS mismatch (50, capped on GET) to challenge.
        let firefox_78 =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0";
        let mut s = server("UNIX_OK", firefox_78);
        s.fetch_metadata_missing = true;
        let v = merge(s, None, false);
        assert_eq!((v.score, v.action), (60, "challenge"), "{:?}", v.reasons);
        assert_eq!(
            sorted_codes(&v),
            ["consistency.os_user_agent", "protocol.fetch_metadata"]
        );
        // Below Chromium 80 the gate spares the UA: the mismatch alone.
        let chrome_79 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36";
        let mut s = server("UNIX_OK", chrome_79);
        s.fetch_metadata_missing = true;
        let v = merge(s, None, false);
        assert_eq!((v.score, v.action), (50, "observe"), "{:?}", v.reasons);
        assert!(!codes_of(&v).contains(&"protocol.fetch_metadata"));
    }

    #[test]
    fn invalid_json_content_type_has_its_own_automation_code() {
        let signal = detection_signal(JSON_CONTENT_TYPE_REASON);
        assert_eq!(
            (signal.code, signal.category, signal.axis),
            ("protocol.content_type", "protocol", Axis::Automation)
        );
        let mut s = server("WINDOWS_OK", CHROME);
        assert!(s.expected_h3);
        s.json_content_type_invalid = true;
        let v = merge(s, None, false);
        assert_eq!(v.score, 10, "{:?}", v.reasons);
        let signal = v
            .signals
            .iter()
            .find(|s| s.code == "protocol.content_type")
            .unwrap_or_else(|| panic!("{:?}", v.signals));
        assert_eq!(signal.message, JSON_CONTENT_TYPE_REASON);
    }

    #[test]
    fn bimodal_human_rhythm_is_not_robotic() {
        // "skim ~2 s / read ~12 s" alternating: high lag-2 autocorrelation but high
        // CV — a genuine human. Must NOT trip the robotic-cadence penalty.
        let mut s = server("WINDOWS_OK", CHROME);
        s.behavior_samples = 13;
        s.behavior_span_secs = 84.0;
        s.mean_gap_ms = 7000.0;
        s.cadence_cv = Some(0.71);
        s.cadence_mad_ratio = Some(0.83);
        s.cadence_autocorr = Some(0.83);
        assert_eq!(
            behavior_penalty(&s).0,
            0,
            "bimodal human rhythm must not be robotic"
        );
        // A jittered-but-clustered beacon (moderate CV + hidden period) still fires.
        s.cadence_cv = Some(0.25);
        s.cadence_mad_ratio = Some(0.30);
        s.cadence_autocorr = Some(0.75);
        assert_eq!(
            behavior_penalty(&s).0,
            18,
            "jittered periodic beacon must fire"
        );
    }

    /// SplitMix64 with the honeypot's constants: seeded beacon schedules.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn uniform(&mut self, lo: f64, hi: f64) -> f64 {
            lo + (hi - lo) * ((self.next() >> 11) as f64 / (1u64 << 53) as f64)
        }
    }

    const BEACON_START_US: u64 = 1_000_000_000_000;
    const BEACON_MS: f64 = 5000.0;

    /// Run request times through the real page-token tracker, assessed at the
    /// last one, and score the series: (points, what the tracker measured).
    fn cadence_of(times_us: &[u64]) -> (u32, crate::behavior::BehaviorStats) {
        let tracker = crate::behavior::BehaviorTracker::default();
        for &t in times_us {
            tracker.record_session("tok", t);
        }
        let st = tracker.assess_session("tok", *times_us.last().unwrap());
        let mut s = server("WINDOWS_OK", CHROME);
        s.set_behavior(&st);
        (behavior_penalty(&s).0, st)
    }

    /// Twelve request times from these eleven gaps (ms).
    fn from_gaps(gaps_ms: impl IntoIterator<Item = f64>) -> Vec<u64> {
        let mut t = BEACON_START_US;
        let mut times = vec![t];
        for gap in gaps_ms {
            t += (gap * 1000.0).round() as u64;
            times.push(t);
        }
        times
    }

    #[test]
    fn beacon_with_up_to_15_percent_gap_jitter_is_robotic() {
        let jittered = |seed, jitter: f64| {
            let mut rng = Rng(seed);
            let gaps: Vec<f64> = (0..11)
                .map(|_| BEACON_MS * (1.0 + rng.uniform(-jitter, jitter)))
                .collect();
            from_gaps(gaps)
        };
        for seed in 0..200 {
            let (points, st) = cadence_of(&jittered(seed, 0.15));
            assert!(points >= 18, "seed {seed}: {st:?}");
        }
        // At ±20% a rare draw spreads the gaps past every branch: a rate, not
        // every seed.
        let fired = (0..2000)
            .filter(|&seed| cadence_of(&jittered(seed, 0.20)).0 >= 18)
            .count();
        assert!(fired >= 1980, "{fired} of 2000");
    }

    #[test]
    fn grid_locked_beacon_with_10_percent_phase_jitter_is_robotic() {
        for seed in 0..200 {
            let mut rng = Rng(seed);
            let times: Vec<u64> = (0..12)
                .map(|k| {
                    let ms = (k as f64 + rng.uniform(-0.1, 0.1)) * BEACON_MS;
                    (BEACON_START_US as i64 + (ms * 1000.0).round() as i64) as u64
                })
                .collect();
            let (points, st) = cadence_of(&times);
            assert!(points >= 18, "seed {seed}: {st:?}");
        }
    }

    #[test]
    fn outlier_padded_beacon_is_caught_by_mad() {
        for k in 1..=4 {
            for seed in 0..200 {
                let mut rng = Rng(seed);
                let mut order: Vec<usize> = (0..11).collect();
                for i in (1..order.len()).rev() {
                    order.swap(i, rng.below(i as u64 + 1) as usize);
                }
                let mut gaps = [BEACON_MS; 11];
                for &i in &order[..k] {
                    gaps[i] = rng.uniform(15_000.0, 20_000.0);
                }
                let (points, st) = cadence_of(&from_gaps(gaps));
                // The long gaps lift CV past its line; the padded series still
                // fits the 120 s window, where MAD sees through it.
                assert!(st.span_secs <= 115.0, "{st:?}");
                assert!(
                    points >= 18 && st.cadence_cv.unwrap() >= 0.15,
                    "k {k} seed {seed}: {st:?}"
                );
            }
        }
    }

    #[test]
    fn drifting_beacon_is_caught_by_autocorrelation() {
        let ramp: Vec<f64> = (0..11).map(|i| 3000.0 + 400.0 * i as f64).collect();
        let sawtooth = [3000.0, 5000.0, 7000.0].repeat(4)[..11].to_vec();
        for gaps in [ramp, sawtooth] {
            let (points, st) = cadence_of(&from_gaps(gaps));
            // Neither CV nor MAD is tight: the hidden period fires.
            assert!(points >= 18, "{st:?}");
            assert!(
                st.cadence_cv.unwrap() >= 0.15 && st.mad_ratio.unwrap() >= 0.10,
                "{st:?}"
            );
        }
    }

    #[test]
    fn timer_quantized_beacons_are_caught_by_dispersion() {
        for seed in 0..200 {
            // Windows' 15.6 ms timer tick.
            let mut rng = Rng(seed);
            let ticks: Vec<f64> = (0..11)
                .map(|_| BEACON_MS + 15.6 * (rng.below(3) as f64 - 1.0))
                .collect();
            let (points, st) = cadence_of(&from_gaps(ticks));
            assert!(points >= 18, "seed {seed}: {st:?}");
            // A background tab runs its timers on whole seconds.
            let mut rng = Rng(seed);
            let mut t = BEACON_START_US;
            let mut aligned = vec![t];
            for _ in 0..11 {
                let gap_us = ((BEACON_MS + rng.uniform(-400.0, 400.0)) * 1000.0).round() as u64;
                t = (t + gap_us).div_ceil(1_000_000) * 1_000_000;
                aligned.push(t);
            }
            let (points, st) = cadence_of(&aligned);
            assert!(
                points >= 18 && st.cadence_cv.unwrap() < 0.15,
                "seed {seed}: {st:?}"
            );
        }
    }

    #[test]
    fn alternating_skim_and_read_is_not_robotic() {
        let gaps = [
            12400.0, 1900.0, 9800.0, 2600.0, 14100.0, 2200.0, 11300.0, 1700.0, 13200.0, 2400.0,
            10600.0,
        ];
        let (points, st) = cadence_of(&from_gaps(gaps));
        // Periodic at lag 2, but far too dispersed for a schedule.
        assert!(st.autocorr_peak.unwrap() > 0.6, "{st:?}");
        assert_eq!(points, 0, "{st:?}");
    }

    #[test]
    fn proxy_headers_flag_intermediary() {
        // No forwarding headers → clean.
        let s = server("WINDOWS_OK", CHROME);
        assert_eq!(proxy_penalty(&s).0, 0);
        // Forwarding header present → weak intermediary tell.
        let mut s2 = server("WINDOWS_OK", CHROME);
        s2.proxy_headers = vec!["x-forwarded-for".into(), "via".into()];
        let (d, r) = proxy_penalty(&s2);
        assert_eq!(d, 6);
        assert!(r.iter().any(|x| x.contains("forwarding headers")));
        // Present + a private/CGNAT forwarded client IP on a NON-datacenter exit
        // (e.g. residential proxy) → full +14.
        let mut s3 = server("WINDOWS_OK", CHROME);
        s3.proxy_headers = vec!["x-forwarded-for".into()];
        s3.proxy_private_client = true;
        assert!(!s3.datacenter);
        assert_eq!(proxy_penalty(&s3).0, 14);
        // Same, but the connection IP is a datacenter → the +8 is suppressed
        // (asn_penalty already scores the cloud-proxy observation), leaving +6.
        let mut s4 = server("WINDOWS_OK", CHROME);
        s4.proxy_headers = vec!["x-forwarded-for".into()];
        s4.proxy_private_client = true;
        s4.datacenter = true;
        assert_eq!(proxy_penalty(&s4).0, 6);
    }

    #[test]
    fn private_or_cgnat_classification() {
        for ip in [
            "10.0.0.1",
            "192.168.1.1",
            "172.16.5.5",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "::ffff:10.0.0.1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(
                is_private_or_cgnat(ip.parse().unwrap()),
                "{ip} should be private/cgnat"
            );
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.10",
            "100.63.255.255",
            "100.128.0.1",
            "2606:4700::1",
        ] {
            assert!(
                !is_private_or_cgnat(ip.parse().unwrap()),
                "{ip} should be public"
            );
        }
    }

    #[test]
    fn frost_timings_are_not_scored_only_a_missing_opfs_is() {
        // What a page measures: async OPFS reads timed by a performance.now()
        // clamped to 0.1 ms (Chrome 155 without COOP/COEP: median 0.7-1.2 ms,
        // minimum 0.4-0.6 ms, every value a multiple of 0.1 ms).
        let mut c = real_browser_client();
        c.storage = Frost {
            opfs: true,
            timer_resolution_ms: 0.1,
            samples: 64,
            read_median_ms: 0.8,
            read_p10_ms: 0.6,
            read_p90_ms: 1.0,
            read_min_ms: 0.4,
            read_stdev_ms: 0.4,
            storage_class: Some("ssd".into()),
            ..Frost::default()
        };
        let storage = |v: &MeVerdict| -> Vec<String> {
            v.signals
                .iter()
                .filter(|s| s.code == "browser.storage")
                .map(|s| s.message.clone())
                .collect()
        };
        let v = merge(server("UNIX_OK", CHROME), Some(&c), false);
        assert!(storage(&v).is_empty(), "{:?}", v.reasons);
        // A median under 0.03 ms, which no clamped timer gives, and the
        // "memory" class, which only old probes send, score nothing.
        c.storage.read_median_ms = 0.004;
        c.storage.read_p90_ms = 0.005;
        c.storage.read_stdev_ms = 0.001;
        c.storage.storage_class = Some("memory".into());
        assert_eq!(score_storage(&c.storage, true), (0, vec![]));
        let v = merge(server("UNIX_OK", CHROME), Some(&c), false);
        assert!(storage(&v).is_empty(), "{:?}", v.reasons);
        // A page without OPFS under a browser UA costs its 10.
        c.storage = Frost {
            error: Some("no_opfs".into()),
            ..Frost::default()
        };
        let reason = "OPFS unavailable for a modern browser UA";
        assert_eq!(score_storage(&c.storage, true), (10, vec![reason.into()]));
        let v = merge(server("UNIX_OK", CHROME), Some(&c), false);
        assert_eq!(storage(&v), vec![reason.to_string()]);
    }

    #[test]
    fn webgl_software_renderer_flags_headless() {
        let js = JsLeaks::default();
        let sw = WebGl {
            reported: true,
            vendor: "Google Inc. (Google)".into(),
            renderer: "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device))".into(),
            params: String::new(),
            shader: String::new(),
            patched: false,
        };
        let (d, r) = score_webgl(&sw, &WebGpu::default(), &js, CHROME, true);
        assert!(d >= 25, "delta {d}");
        assert!(r.iter().any(|x| x.contains("Software WebGL renderer")));
        // A real hardware GPU is clean.
        let hw = WebGl {
            reported: true,
            vendor: "Google Inc. (NVIDIA)".into(),
            renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0)".into(),
            params: String::new(),
            shader: String::new(),
            patched: false,
        };
        assert_eq!(score_webgl(&hw, &WebGpu::default(), &js, CHROME, true).0, 0);
        // Non-browser UA: handled elsewhere, no WebGL scoring.
        assert_eq!(
            score_webgl(&sw, &WebGpu::default(), &js, CHROME, false).0,
            0
        );
    }

    #[test]
    fn webgl_gpu_platform_mismatch_flags() {
        let js = JsLeaks {
            platform: Some("Win32".into()),
            ..Default::default()
        };
        let apple = WebGl {
            reported: true,
            vendor: "Apple".into(),
            renderer: "Apple M3 Pro".into(),
            params: String::new(),
            shader: String::new(),
            patched: false,
        };
        let (d, r) = score_webgl(&apple, &WebGpu::default(), &js, CHROME, true);
        assert!(d >= 15);
        assert!(r.iter().any(|x| x.contains("contradicts claimed platform")));
    }

    #[test]
    fn webgl_shaders_name_the_backend_the_renderer_string_hides() {
        let js = JsLeaks {
            platform: Some("Win32".into()),
            ..Default::default()
        };
        let points = |renderer: &str, shader: &str, ua: &str| {
            let mut g = gl("Google Inc. (NVIDIA)", renderer, "16384|16384|16384");
            g.shader = shader.into();
            score_webgl(&g, &WebGpu::default(), &js, ua, true)
        };
        let d3d = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)";
        assert_eq!(points(d3d, "hlsl", CHROME).0, 0);
        // An unknown language, an old probe, a renderer naming no backend.
        assert_eq!(points(d3d, "", CHROME).0, 0);
        assert_eq!(points("Mali-G715", "spirv", CHROME).0, 0);
        // SwiftShader (Vulkan) under a Windows GPU's name, limits patched too.
        let (d, r) = points(d3d, "spirv", CHROME);
        assert_eq!(d, 20);
        assert_eq!(detection_signal(&r[0]).code, "browser.gpu");
        // `--use-angle=gl` says OpenGL itself.
        let opengl = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070/PCIe/SSE2, OpenGL 4.5.0)";
        assert_eq!(points(opengl, "glsl", CHROME).0, 0);
        // The limits already tell the same lie: counted once.
        let mut both = gl("Google Inc. (NVIDIA)", d3d, "8192|16384|8192");
        both.shader = "spirv".into();
        assert_eq!(
            score_webgl(&both, &WebGpu::default(), &js, CHROME, true).0,
            20
        );
    }

    fn gl(vendor: &str, renderer: &str, params: &str) -> WebGl {
        WebGl {
            reported: true,
            vendor: vendor.into(),
            renderer: renderer.into(),
            params: params.into(),
            shader: String::new(),
            patched: false,
        }
    }

    fn on(platform: &str) -> JsLeaks {
        JsLeaks {
            platform: Some(platform.into()),
            ..Default::default()
        }
    }

    const D3D11_RTX: &str =
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)";
    const METAL_M2: &str = "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)";

    #[test]
    fn webgl_backend_must_exist_on_the_claimed_platform() {
        let flagged = |g: &WebGl, plat: &str| {
            let (d, r) = score_webgl(g, &WebGpu::default(), &on(plat), CHROME, true);
            d >= 15 && r.iter().any(|x| x.contains("contradicts claimed platform"))
        };
        // Direct3D off Windows, Metal or a macOS GL driver off Apple.
        assert!(flagged(
            &gl("Google Inc. (NVIDIA)", D3D11_RTX, ""),
            "MacIntel"
        ));
        assert!(flagged(&gl("Google Inc. (Apple)", METAL_M2, ""), "Win32"));
        // puppeteer-extra-stealth's default renderer under a Windows UA.
        assert!(flagged(
            &gl("Intel Inc.", "Intel Iris OpenGL Engine", ""),
            "Win32"
        ));
        // Phone GPUs on Apple platforms, desktop GPUs on an iPhone.
        assert!(flagged(&gl("Qualcomm", "Adreno (TM) 740", ""), "MacIntel"));
        assert!(flagged(
            &gl("NVIDIA", "NVIDIA GeForce GTX 1080", ""),
            "iPhone"
        ));

        // Real combinations stay clean.
        let clean = |g: &WebGl, plat: &str| {
            score_webgl(g, &WebGpu::default(), &on(plat), CHROME, true).0 == 0
        };
        assert!(clean(&gl("Google Inc. (NVIDIA)", D3D11_RTX, ""), "Win32"));
        assert!(clean(&gl("Google Inc. (Apple)", METAL_M2, ""), "MacIntel"));
        // Snapdragon X laptops run Windows on an Adreno GPU.
        assert!(clean(
            &gl(
                "Google Inc. (Qualcomm)",
                "ANGLE (Qualcomm, Qualcomm(R) Adreno(TM) X1-85 GPU Direct3D11 vs_5_0 ps_5_0, D3D11)",
                "16384|16384|16384|16384x16384|16|16|",
            ),
            "Win32"
        ));
        // Tegra Android, Mali Chromebooks, Asahi Linux on Apple silicon, WSLg.
        assert!(clean(
            &gl("NVIDIA Corporation", "NVIDIA Tegra", ""),
            "Linux aarch64"
        ));
        assert!(clean(&gl("ARM", "Mali-G72", ""), "Linux aarch64"));
        assert!(clean(
            &gl("Asahi", "Apple M1 (G13G B1)", ""),
            "Linux aarch64"
        ));
        assert!(clean(
            &gl(
                "Google Inc. (Microsoft Corporation)",
                "ANGLE (Microsoft Corporation, D3D12 (NVIDIA GeForce RTX 3060), OpenGL 4.6)",
                "",
            ),
            "Linux x86_64"
        ));
        // Safari on an iPhone, and an iPad (which reports MacIntel).
        assert!(clean(&gl("Apple Inc.", "Apple GPU", ""), "iPhone"));
        assert!(clean(&gl("Apple Inc.", "Apple GPU", ""), "MacIntel"));
    }

    #[test]
    fn webgl_limits_must_match_the_claimed_backend() {
        const FIREFOX: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        // Chrome 155 headless on SwiftShader.
        const SWIFTSHADER: &str =
            "8192|16384|8192|8192x8192|16|32|WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)";
        const HARDWARE: &str = "16384|16384|16384|32767x32767|16|16|WebGL GLSL ES 1.0 (OpenGL ES GLSL ES 1.0 Chromium)";
        let limits = |g: &WebGl, plat: &str, ua: &str| {
            score_webgl(g, &WebGpu::default(), &on(plat), ua, true)
                .1
                .into_iter()
                .any(|r| r.contains("WebGL limits contradict"))
        };
        // A replaced renderer string over SwiftShader.
        assert!(limits(
            &gl("Google Inc. (NVIDIA)", D3D11_RTX, SWIFTSHADER),
            "Win32",
            CHROME
        ));
        assert!(limits(
            &gl("Google Inc. (Apple)", METAL_M2, SWIFTSHADER),
            "MacIntel",
            CHROME
        ));
        // The real GPU, an unparsable or missing limit set, and other engines.
        assert!(!limits(
            &gl("Google Inc. (NVIDIA)", D3D11_RTX, HARDWARE),
            "Win32",
            CHROME
        ));
        assert!(!limits(
            &gl("Google Inc. (NVIDIA)", D3D11_RTX, ""),
            "Win32",
            CHROME
        ));
        assert!(!limits(
            &gl("Google Inc. (NVIDIA)", D3D11_RTX, SWIFTSHADER),
            "Win32",
            FIREFOX
        ));
        // Direct3D feature level 10 (vs_4_1) makes no 16384 promise.
        assert!(!limits(
            &gl(
                "Google Inc. (Intel)",
                "ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_4_1 ps_4_1, D3D11)",
                SWIFTSHADER,
            ),
            "Win32",
            CHROME
        ));
        // macOS OpenGL makes none either: a pre-Metal Mac reports 8192, bare
        // under a pre-ANGLE Chrome (87 on OS X 10.10) and wrapped under
        // OpenCore. Stealth's default "Intel Iris OpenGL Engine" over
        // SwiftShader is the same string.
        for (vendor, renderer) in [
            ("NVIDIA Corporation", "NVIDIA GeForce 9400M OpenGL Engine"),
            (
                "Google Inc. (Intel Inc.)",
                "ANGLE (Intel Inc., Intel HD Graphics 3000 OpenGL Engine, OpenGL 2.1)",
            ),
        ] {
            assert!(!limits(
                &gl(vendor, renderer, SWIFTSHADER),
                "MacIntel",
                CHROME
            ));
        }
    }

    /// Windows' WARP adapter as Chromium 144+ names it on a Windows without a
    /// usable GPU (ANGLE over Direct3D 11), and SwiftShader as Chromium names
    /// it on Windows and Linux alike, with its limits (Chrome 155).
    const WARP_GL: &str = "ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)";
    const SWIFTSHADER_GL: &str = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)";
    const SWIFTSHADER_LIMITS: &str = "8192|16384|8192|8192x8192|16|32";
    /// WARP under WSLg: a Linux Chrome over ANGLE's GL backend over Mesa's
    /// d3d12 driver, which names its adapter "D3D12 (<description>)".
    const WSLG_WARP_GL: &str = "ANGLE (Microsoft Corporation, D3D12 (Microsoft Basic Render Driver), OpenGL 4.6 (Core Profile) Mesa 24.2.8-1ubuntu1~24.04.1)";
    const LINUX_CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const EDGE_WINDOWS: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";

    fn webgl_codes(reasons: &[String]) -> Vec<&'static str> {
        reasons.iter().map(|r| detection_signal(r).code).collect()
    }

    #[test]
    fn warp_is_a_soft_gpu_signal_and_swiftshader_stays_a_headless_tell() {
        const FIREFOX: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        // WARP as Edge and Chrome 144+ name it, as Chromium did before the
        // device id, and as Firefox's sanitizer keeps it; with or without
        // navigator.platform; and as a Linux Chrome under WSLg names it.
        for (vendor, renderer, ua, plat) in [
            (
                "Google Inc. (Microsoft)",
                WARP_GL,
                EDGE_WINDOWS,
                Some("Win32"),
            ),
            ("Google Inc. (Microsoft)", WARP_GL, CHROME, None),
            (
                "Google Inc.",
                "ANGLE (Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0)",
                CHROME,
                Some("Win32"),
            ),
            (
                "Other",
                "ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0)",
                FIREFOX,
                Some("Win32"),
            ),
            (
                "Google Inc. (Microsoft Corporation)",
                WSLG_WARP_GL,
                LINUX_CHROME,
                Some("Linux x86_64"),
            ),
        ] {
            let js = JsLeaks {
                platform: plat.map(Into::into),
                ..Default::default()
            };
            let (points, reasons) = score_webgl(
                &gl(vendor, renderer, HARDWARE_LIMITS),
                &WebGpu::default(),
                &js,
                ua,
                true,
            );
            assert_eq!(points, WARP_POINTS, "{renderer}: {reasons:?}");
            assert_eq!(reasons, [format!("{WARP_REASON}: {renderer}")]);
            assert_eq!(webgl_codes(&reasons), ["browser.software_gpu"]);
            assert_eq!(detection_signal(&reasons[0]).category, "browser");
        }
        // SwiftShader in the same browser, and Mesa's rasterizer, keep 25.
        for (renderer, plat) in [(SWIFTSHADER_GL, "Win32"), ("llvmpipe", "Linux x86_64")] {
            let (points, reasons) = score_webgl(
                &gl("Google Inc. (Google)", renderer, SWIFTSHADER_LIMITS),
                &WebGpu::default(),
                &on(plat),
                EDGE_WINDOWS,
                true,
            );
            assert_eq!(points, 25, "{renderer}: {reasons:?}");
            assert_eq!(webgl_codes(&reasons), ["automation.headless_hint"]);
        }
        // Alone, WARP never reaches observe.
        assert_eq!(action_for(WARP_POINTS + 1), "clean");
    }

    #[test]
    fn a_replaced_or_foreign_warp_string_keeps_the_rasterizer_weight() {
        let score = |renderer: &str, params: &str, plat: &str| {
            score_webgl(
                &gl("Google Inc. (Microsoft)", renderer, params),
                &WebGpu::default(),
                &on(plat),
                EDGE_WINDOWS,
                true,
            )
        };
        // WARP's string over SwiftShader: Direct3D 11 at feature level 11
        // promises 16384 in software too, so the limits give it away.
        let (points, reasons) = score(WARP_GL, SWIFTSHADER_LIMITS, "Win32");
        assert_eq!(points, WARP_POINTS + 20, "{reasons:?}");
        assert!(
            reasons[1].starts_with(
                "WebGL limits contradict the claimed GPU: MAX_TEXTURE_SIZE 8192 is below the 16384 every Direct3D 11 GPU supports"
            ),
            "{reasons:?}"
        );
        assert_eq!(score(WARP_GL, HARDWARE_LIMITS, "Win32").0, WARP_POINTS);
        // A bare "Basic Render" (no Chromium or Firefox string), one beside a
        // rasterizer's name, and WARP under another OS keep the 25.
        let (points, reasons) = score("Microsoft Basic Render Driver", "", "Win32");
        assert_eq!(points, 25, "{reasons:?}");
        assert_eq!(webgl_codes(&reasons), ["automation.headless_hint"]);
        let both = format!("{WARP_GL} SwiftShader");
        assert_eq!(score(&both, "", "Win32").0, 25);
        let (points, reasons) = score(WARP_GL, HARDWARE_LIMITS, "MacIntel");
        assert_eq!(points, 25 + 15, "{reasons:?}");
        assert_eq!(
            webgl_codes(&reasons),
            ["automation.headless_hint", "consistency.platform"]
        );
        // Mesa's d3d12 WARP only under a Linux platform: WSLg runs Linux
        // browsers, and Windows ones draw through ANGLE's Direct3D backend.
        for plat in ["Win32", "MacIntel"] {
            let (points, reasons) = score(WSLG_WARP_GL, HARDWARE_LIMITS, plat);
            assert_eq!(points, 25, "{plat}: {reasons:?}");
            assert_eq!(webgl_codes(&reasons), ["automation.headless_hint"]);
        }
    }

    #[test]
    fn edge_on_a_windows_without_a_gpu_stays_clean() {
        // An Edge on Windows that draws WebGL with WARP and shows nothing else:
        // as a headless tell (25) it would be one point under observe.
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS);
        let v = merge(server("WINDOWS_OK", EDGE_WINDOWS), Some(&c), true);
        assert_eq!(
            (v.score, v.action),
            (WARP_POINTS, "clean"),
            "{:?}",
            v.reasons
        );
        assert_eq!(codes_of(&v), ["browser.software_gpu"]);
        assert_eq!(v.signals[0].category, "browser");
        // Beside "download PDFs" (no plugins, no viewer) too, which is no
        // headless tell alone.
        c.js.plugins = 0;
        c.js.pdf_viewer_enabled = Some(false);
        let v = merge(server("WINDOWS_OK", EDGE_WINDOWS), Some(&c), true);
        assert_eq!(
            (v.score, v.action),
            (WARP_POINTS, "clean"),
            "{:?}",
            v.reasons
        );
        // SwiftShader in the same browser is a headless tell. It does not count
        // for the plugin rule: a VDI image that draws with it
        // (EnableUnsafeSwiftShader) may download PDFs by the same policy.
        c.webgl = gl("Google Inc. (Google)", SWIFTSHADER_GL, SWIFTSHADER_LIMITS);
        let v = merge(server("WINDOWS_OK", EDGE_WINDOWS), Some(&c), true);
        assert_eq!((v.score, v.action), (25, "clean"), "{:?}", v.reasons);
        // The shell's notification state beside it does.
        c.js.permission_anomaly = true;
        let v = merge(server("WINDOWS_OK", EDGE_WINDOWS), Some(&c), true);
        assert_eq!(
            (v.score, v.action),
            (25 + 10 + 8, "observe"),
            "{:?}",
            v.reasons
        );
    }

    const SAFARI_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15";
    const HARDWARE_LIMITS: &str = "16384|16384|16384|16384x16384|16|16|WebGL GLSL ES 1.0";
    const APPLE_GL: &str = "Google Inc. (Apple)";

    fn adapter(vendor: &str, fallback: bool) -> WebGpu {
        WebGpu {
            reported: true,
            present: true,
            adapter: true,
            vendor: vendor.into(),
            fallback,
        }
    }

    #[test]
    fn gpu_api_conflict_matrix() {
        let conflict = |gl_vendor: &str, gl_renderer: &str, gpu: &str, fallback: bool| {
            gpu_api_conflict(
                &gl_renderer.to_ascii_lowercase(),
                &gl_vendor.to_ascii_lowercase(),
                gpu,
                fallback,
            )
        };
        const APPLE: &str = APPLE_GL;
        // Chrome on Apple silicon: one GPU, both APIs name Apple.
        assert!(!conflict(APPLE, METAL_M2, "apple", false));
        // An Intel Mac with an AMD GPU: WebGL on the AMD, the low-power adapter
        // on the Intel. Both non-Apple: never compared further.
        assert!(!conflict(
            "Google Inc. (AMD)",
            "ANGLE (AMD, ANGLE Metal Renderer: AMD Radeon Pro 5500M, Unspecified Version)",
            "intel",
            false
        ));
        // Across the boundary.
        assert!(conflict(APPLE, METAL_M2, "nvidia", false));
        assert!(conflict("Google Inc. (NVIDIA)", D3D11_RTX, "apple", false));
        assert!(conflict(
            "Google Inc. (Qualcomm)",
            "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)",
            "apple",
            false
        ));
        // SwiftShader's adapter (google), fallback or not; any fallback adapter.
        assert!(!conflict(APPLE, METAL_M2, "google", false));
        assert!(!conflict(APPLE, METAL_M2, "google", true));
        assert!(!conflict(APPLE, METAL_M2, "nvidia", true));
        // Software, masked, anonymised and virtual WebGL, each naming Apple
        // too, so every row needs its exclusion.
        assert!(!conflict(
            "Google Inc. (Apple)",
            "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
            "nvidia",
            false
        ));
        assert!(!conflict("Apple Inc.", "Apple GPU", "amd", false));
        assert!(!conflict(
            "Apple",
            "Apple Software Renderer",
            "nvidia",
            false
        ));
        assert!(!conflict(
            "Mozilla",
            "Apple M1, or similar",
            "nvidia",
            false
        ));
        assert!(!conflict(
            "Google Inc. (Parallels)",
            "ANGLE (Parallels, Parallels using Apple M1 (Compat) Direct3D11 vs_5_0 ps_5_0, D3D11)",
            "nvidia",
            false
        ));
        assert!(conflict("", "Apple M1 (G13G B1)", "nvidia", false));
        for word in [
            "swiftshader",
            "llvmpipe",
            "softpipe",
            "software",
            "basic render",
            "mesa offscreen",
            "mozilla",
            "vmware",
            "virtualbox",
            "parallels",
            "virgl",
            "virtio",
        ] {
            let renderer = format!("{word} (Apple M1 (G13G B1))");
            assert!(!conflict("", &renderer, "nvidia", false), "{word}");
        }
        assert!(!conflict(
            "Mesa",
            "virgl (Apple M1 (G13G B1))",
            "mesa",
            false
        ));
        assert!(!conflict(
            "Mesa",
            "virgl (Apple M1 (G13G B1))",
            "nvidia",
            false
        ));
        // Brave withholds the adapter vendor.
        assert!(!conflict(APPLE, METAL_M2, "", false));
        // A renderer naming both sides.
        assert!(!conflict(
            APPLE,
            "ANGLE (Apple, ANGLE Metal Renderer: AMD Radeon Pro 5500M on Apple, Unspecified Version)",
            "nvidia",
            false
        ));
    }

    #[test]
    fn a_spoofed_gpu_is_one_webgl_finding() {
        let codes = |reasons: &[String]| {
            reasons
                .iter()
                .map(|r| detection_signal(r).code)
                .collect::<Vec<_>>()
        };
        // Metal under Win32 is already the platform finding: the adapter adds
        // nothing beside it.
        let (points, reasons) = score_webgl(
            &gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS),
            &adapter("nvidia", false),
            &on("Win32"),
            CHROME,
            true,
        );
        assert_eq!(points, 15, "{reasons:?}");
        assert_eq!(codes(&reasons), ["consistency.platform"]);
        // Under the matching platform, the adapter is the only witness.
        let (points, reasons) = score_webgl(
            &gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS),
            &adapter("nvidia", false),
            &on("MacIntel"),
            CHROME_MAC,
            true,
        );
        assert_eq!(points, 15, "{reasons:?}");
        assert_eq!(codes(&reasons), ["consistency.gpu_api"]);
        // Software WebGL is its own finding, never a GPU-API one.
        let (points, reasons) = score_webgl(
            &gl(
                "Google Inc. (Google)",
                "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
                "",
            ),
            &adapter("apple", false),
            &on("MacIntel"),
            CHROME_MAC,
            true,
        );
        assert_eq!(points, 25, "{reasons:?}");
        assert_eq!(codes(&reasons), ["automation.headless_hint"]);
    }

    #[test]
    fn safari_webgl_mask_is_never_a_gpu_api_witness() {
        // Safari says "Apple GPU" on every Mac, while its WebGPU vendor is the
        // Metal device's first word ("amd" on an Intel Mac with a Radeon).
        let masked = gl("Apple Inc.", "Apple GPU", "");
        for ua in [SAFARI_MAC, CHROME_MAC] {
            assert_eq!(
                score_webgl(&masked, &adapter("amd", false), &on("MacIntel"), ua, true),
                (0, Vec::new()),
                "{ua}"
            );
        }
        // Only Chromium's two APIs read the same PCI vendor.
        assert_eq!(
            score_webgl(
                &gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS),
                &adapter("nvidia", false),
                &on("MacIntel"),
                SAFARI_MAC,
                true
            )
            .0,
            0
        );
    }

    #[test]
    fn webgl_reasons_quoting_the_renderer_keep_their_code() {
        // The renderer string is the client's: words another branch keys on
        // must not move the finding to the anonymity axis.
        let visit = |renderer: &str| {
            let mut c = real_browser_client();
            c.webgl.renderer = renderer.into();
            merge(server("WINDOWS_OK", CHROME), Some(&c), true)
        };
        let plain = visit(SWIFTSHADER_GL);
        let crafted = visit(&format!("{SWIFTSHADER_GL} intercepting proxy"));
        for v in [&plain, &crafted] {
            assert_eq!(codes_of(v), ["automation.headless_hint"], "{:?}", v.reasons);
            assert_eq!((v.score, v.anonymity), (25, 0));
        }
        let plain = visit(WARP_GL);
        let crafted = visit(&format!("{WARP_GL} intercepting proxy udp egress"));
        for v in [&plain, &crafted] {
            assert_eq!(codes_of(v), ["browser.software_gpu"], "{:?}", v.reasons);
            assert_eq!((v.score, v.anonymity), (WARP_POINTS, 0));
        }
        let platform = detection_signal(
            "WebGL GPU 'x udp egress' contradicts claimed platform 'Win32' (Apple GPUs only ship in Apple devices; spoofed UA)",
        );
        assert_eq!(platform.code, "consistency.platform");
        let api = detection_signal(GPU_API_REASON);
        assert_eq!(api.code, "consistency.gpu_api");
        assert_eq!(api.axis, Axis::Automation);
    }

    #[test]
    fn behavior_robotic_cadence_flags() {
        let mut s = server("WINDOWS_OK", CHROME);
        // Sustained metronomic polling: 12 samples over 60s, ~5s apart, CV ~0.
        s.behavior_samples = 12;
        s.behavior_span_secs = 60.0;
        s.mean_gap_ms = 5000.0;
        s.cadence_cv = Some(0.03);
        let (d, r) = behavior_penalty(&s);
        assert!(d >= 18, "delta {d}");
        assert!(r.iter().any(|x| x.contains("Robotic request cadence")));
    }

    #[test]
    fn behavior_page_load_burst_is_clean() {
        let mut s = server("WINDOWS_OK", CHROME);
        // A page load: 15 requests, ~40ms apart, span <1s — low CV but tiny gap
        // and short span, so NOT flagged as robotic.
        s.behavior_samples = 15;
        s.behavior_span_secs = 0.6;
        s.mean_gap_ms = 40.0;
        s.cadence_cv = Some(0.05);
        s.req_count_10s = 15;
        s.req_count_60s = 15;
        assert_eq!(behavior_penalty(&s).0, 0);
    }

    #[test]
    fn behavior_sustained_rate_flags() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.req_count_60s = 300; // automated crawl
        let (d, r) = behavior_penalty(&s);
        assert_eq!(d, 15);
        assert!(r.iter().any(|x| x.contains("Sustained high request rate")));
    }

    #[test]
    fn dns_leak_flags() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.dns_leak = true;
        let (d, r) = dns_penalty(&s);
        assert_eq!(d, 15);
        assert!(r.contains("DNS resolver"));
        assert_eq!(dns_penalty(&server("WINDOWS_OK", CHROME)).0, 0);
    }

    #[test]
    fn colocated_low_hops_flags() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.hops = Some(2); // co-located with the server
        let (d, r) = hops_penalty(&s);
        assert_eq!(d, 12);
        assert!(r.contains("hops"));
        // Residential distance is clean.
        assert_eq!(hops_penalty(&server("WINDOWS_OK", CHROME)).0, 0);
        // Unknown hops (not captured) → no penalty.
        let mut s2 = server("WINDOWS_OK", CHROME);
        s2.hops = None;
        assert_eq!(hops_penalty(&s2).0, 0);
    }

    #[test]
    fn public_ip_classification() {
        use std::net::IpAddr;
        assert!(is_public_ip("8.8.8.8".parse::<IpAddr>().unwrap()));
        assert!(is_public_ip("2606:4700::1111".parse::<IpAddr>().unwrap()));
        assert!(!is_public_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_public_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(!is_public_ip("192.168.1.1".parse::<IpAddr>().unwrap()));
        assert!(!is_public_ip("::1".parse::<IpAddr>().unwrap()));
        assert!(!is_public_ip("fe80::1".parse::<IpAddr>().unwrap())); // link-local
        assert!(!is_public_ip("fc00::1".parse::<IpAddr>().unwrap())); // ULA
        assert!(!is_public_ip("100.64.0.1".parse::<IpAddr>().unwrap())); // CGNAT
        assert!(!is_public_ip("224.0.0.1".parse::<IpAddr>().unwrap())); // multicast
        assert!(!is_public_ip("2001:db8::1".parse::<IpAddr>().unwrap())); // documentation
    }

    #[test]
    fn datacenter_browser_ua_flags() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.datacenter = true;
        s.asn = Some(24940);
        s.asn_org = Some("Hetzner Online GmbH".into());
        let (d, r) = asn_penalty(&s);
        assert_eq!(d, 25);
        assert!(r.contains("Hetzner"));
        // residential is clean
        assert_eq!(asn_penalty(&server("WINDOWS_OK", CHROME)).0, 0);
        // non-browser from datacenter: corroborating, lower weight
        let mut s2 = server("UNIX_OK", "curl/8.5.0");
        s2.datacenter = true;
        assert_eq!(asn_penalty(&s2).0, 10);
    }

    #[test]
    fn fallback_fingerprint_does_not_drive_strong_rules() {
        // A per-IP fallback fingerprint (fp_exact = false) must not trigger the
        // high-weight network rules — it could belong to another NAT client.
        let mut s = server("UNIX_OK", CHROME); // would be OS_MISMATCH if exact
        s.fp_exact = false;
        s.ja4_exact = false;
        s.tls_grease = Some(false); // would trip JA4-GREASE if exact
        s.hops = Some(1); // would trip co-location if exact
        assert_eq!(grease_rule(&s).0, 0, "JA4 rule must not fire on fallback");
        assert_eq!(hops_penalty(&s).0, 0, "hop rule must not fire on fallback");
    }

    #[test]
    fn tls_no_grease_for_browser_ua_flags() {
        // Browser UA but the captured ClientHello had no GREASE -> non-browser
        // TLS stack wearing a browser UA (naive scraper).
        let mut s = server("WINDOWS_OK", CHROME);
        s.tls_grease = Some(false);
        let (d, r) = grease_rule(&s);
        assert_eq!(d, 20);
        assert!(r.contains("GREASE"));
        // A real browser (GREASE present) is clean.
        let s2 = server("WINDOWS_OK", CHROME);
        assert_eq!(grease_rule(&s2).0, 0);
        // No ClientHello captured -> fail open, no penalty.
        let mut s3 = server("WINDOWS_OK", CHROME);
        s3.tls_grease = None;
        assert_eq!(grease_rule(&s3).0, 0);
        // Non-browser UA (curl) is handled by the UA layer, not here.
        let mut s4 = server("UNIX_OK", "curl/8.5.0");
        s4.tls_grease = Some(false);
        assert_eq!(grease_rule(&s4).0, 0);
        // A specific tool JA4 is not a database rule; only the semantic no-GREASE
        // property contributes.
        let mut s5 = server("WINDOWS_OK", CHROME);
        s5.ja4 = Some("t12d2708h2_a2460661a67a_eed5f1524d5c".into());
        s5.tls_grease = Some(false);
        let (d5, r5) = grease_rule(&s5);
        assert_eq!(d5, 20);
        assert!(r5.contains("no GREASE"));
        // Real Brave/Chrome over HTTP/3: the ClientHello is a QUIC JA4q (`q…`).
        // The passive GREASE read is unreliable there and QUIC already proves a
        // genuine TLS 1.3 stack, so the GREASE heuristic must NOT fire.
        let mut s6 = server("DARWIN_OK", CHROME);
        s6.ja4 = Some("q13d0311h3_55b375c5d22e_653d80c3fe9d".into());
        s6.tls_grease = Some(false);
        assert_eq!(
            grease_rule(&s6).0,
            0,
            "GREASE heuristic must not fire over QUIC"
        );
    }

    #[test]
    fn both_scorers_judge_a_tcp_hello_alike() {
        // Every captured TCP hello (and Chrome's WebSocket ones over HTTP/3),
        // under its own UA and each judged family's: `merge` and v21 name the
        // same stack finding, part for part, or none.
        let uas = [
            CHROME,
            FIREFOX_LINUX,
            SAFARI_26,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1",
            "curl/8.14.1",
        ];
        let stack_reason = |reasons: &[String]| {
            reasons
                .iter()
                .find(|r| detection_signal(r).code == "protocol.tls_fingerprint")
                .cloned()
        };
        let mut hellos: Vec<(&str, crate::tls_fp::ClientHello, Option<&str>)> =
            crate::stack_fp::captured::HELLOS
                .iter()
                .map(|h| (h.name, h.parse(), Some(h.ua).filter(|ua| !ua.is_empty())))
                .collect();
        for ch in crate::stack_fp::captured::chrome155_ws() {
            hellos.push(("chrome155_ws", ch, None));
        }
        let mut judged = 0;
        for (name, ch, own_ua) in &hellos {
            let ja4 = crate::tls_fp::ja4(ch).0;
            let sibling = SiblingHello {
                ja4: ja4.clone(),
                grease: ch.has_grease,
                marks: Some(ch.marks()),
                legacy: crate::tls_fp::legacy_classes(&ch.ciphers),
                non_chromium_suites: crate::stack_fp::non_chromium_suites(ch.ciphers.clone()),
                captured_at: 0,
            };
            for (ua, h3) in uas
                .iter()
                .copied()
                .chain(*own_ua)
                .flat_map(|ua| [(ua, false), (ua, true)])
            {
                let mut s = server("UNIX_OK", ua);
                let mut so = crate::fp_v21::ServerObserved {
                    user_agent: Some(ua.into()),
                    ..Default::default()
                };
                if h3 {
                    // An HTTP/3 page load whose /ws connections sent it.
                    s.protocol = "h3";
                    s.ja4 = Some("q13d0311h3_55b375c5d22e_653d80c3fe9d".into());
                    s.tls_alpn = vec!["h3".into()];
                    s.sibling_hello = Some(sibling.clone());
                    so.sibling_hello = Some(sibling.clone());
                } else {
                    s.protocol = if ch.alpns.iter().any(|p| p == "h2") {
                        "h2"
                    } else {
                        "h1"
                    };
                    s.ja4 = Some(ja4.clone());
                    s.tls_grease = Some(ch.has_grease);
                    s.tls_alpn = ch.alpns.clone();
                    s.tls_semantic_issues = ch.semantic_issues;
                    s.tls_marks = Some(ch.marks());
                    s.tls_legacy_suites = sibling.legacy;
                    s.tls_non_chromium_suites = sibling.non_chromium_suites;
                    so.tls_grease = s.tls_grease;
                    so.tls_semantic_issues = s.tls_semantic_issues;
                    so.tls_marks = s.tls_marks;
                    so.tls_legacy_suites = s.tls_legacy_suites;
                    so.tls_non_chromium_suites = s.tls_non_chromium_suites;
                }
                so.protocol = s.protocol.into();
                so.ja4 = s.ja4.clone();
                so.alpn = s.tls_alpn.clone();
                let me = merge(s, None, true);
                let v21 = crate::fp_v21::score(&so, &crate::fp_v21::ClientObserved::default());
                let found = stack_reason(&me.reasons);
                assert_eq!(
                    found,
                    stack_reason(&v21.reasons),
                    "{name} under {ua}, h3 {h3}"
                );
                judged += usize::from(found.is_some());
            }
        }
        // Foreign stacks under each judged family's UA were found.
        assert!(judged > 100, "{judged}");
    }

    /// The transport findings of a verdict's reasons, in order: what both
    /// scorers must agree on, part for part.
    fn transport_reasons(reasons: &[String]) -> Vec<String> {
        reasons
            .iter()
            .filter(|r| {
                matches!(
                    detection_signal(r).code,
                    "protocol.tls_fingerprint"
                        | "protocol.h2_fingerprint"
                        | "protocol.h3_fingerprint"
                        | "protocol.quic_fingerprint"
                        | "protocol.quic_initial"
                        | "protocol.sni_host"
                        | "network.interception"
                )
            })
            .cloned()
            .collect()
    }

    #[test]
    fn both_scorers_judge_a_transport_stack_alike() {
        // The rest of `/me`'s transport stack, read from the request as each
        // handler reads it: every captured HTTP/2 preface (and curl's,
        // Firefox's and WebKit's orders), every captured QUIC hello and HTTP/3
        // preface, and the TLS server name against the Host, under each judged
        // family's UA and ones that are not judged: `merge` and v21 name the
        // same findings, part for part, or none.
        use crate::stack_fp::tests::{chrome_prefix, preface};
        const IOS_SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1";
        const WEBVIEW: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
        let uas = [
            CHROME,
            CHROME_ANDROID,
            WEBVIEW,
            HEADLESS_CHROME,
            FIREFOX_LINUX,
            SAFARI_26,
            IOS_SAFARI,
            CRIOS,
            "curl/8.14.1",
        ];
        let h2_prefaces: Vec<Option<Vec<u8>>> = vec![
            None,
            Some(chrome_prefix()),
            Some(preface(&[(3, 100), (4, 33_554_432)], &[2, 4, 7, 1])),
            Some(preface(&[(1, 65_536)], &[2, 4, 1, 7])),
            Some(preface(&[(2, 0)], &[2, 7, 4, 1])),
        ];
        let quic_hellos = [
            "chrome113_full",
            "chrome120_headless_shell",
            "chrome155_full",
            "curl8.14_openssl3.5",
            "curlcffi0163_chrome150",
            "curlcffi0163_safari260ios",
            "firefox158",
            "quic-go0.54",
            "quinn0.11",
            "safari270_ios",
            "webkit_ios18",
        ];
        let h3_prefaces = [
            "chrome155_full",
            "curl8.14",
            "curlcffi0163_chrome146",
            "quic-go0.54",
            "quinn0.11",
        ];
        let names: [Option<Option<&str>>; 4] = [
            Some(Some("bot.pwn-all.com")),
            Some(Some("cdn.example")),
            Some(None),
            None,
        ];
        let uri: axum::http::Uri = "https://bot.pwn-all.com/api/fp/observation"
            .parse()
            .unwrap();
        let headers = axum::http::HeaderMap::new();
        let extensions = |name: Option<Option<&str>>| {
            let mut ext = axum::http::Extensions::new();
            if let Some(name) = name {
                ext.insert(crate::stack_fp::TlsServerName(name.map(Into::into)));
            }
            ext
        };
        // One request through both: `/me` reads its connection as `me_post`
        // and `h3_server` do, v21 through `apply_transport_observed`. With
        // `rendered`, under the Windows Chrome UA, the page's decoys show it
        // laid out and its worker agreed.
        let rendered_chrome = agreeing_windows_chrome();
        let worker = crate::fp_v21::ClientObserved {
            media_codecs_worker: "110101".into(),
            ..Default::default()
        };
        let judge =
            |ua: &str, protocol: &'static str, ext: &axum::http::Extensions, rendered: bool| {
                let mut s = server("UNKNOWN", ua);
                s.protocol = protocol;
                (s.ja4, s.ja4_exact, s.tls_grease, s.tls_marks) = (None, false, None, None);
                s.tls_alpn.clear();
                s.sni_host = crate::web_service::request_sni_host(ext, &uri, &headers);
                s.h2 = ext
                    .get::<crate::stack_fp::ConnPrefix>()
                    .and_then(|prefix| prefix.h2_print());
                s.h3 = ext
                    .get::<crate::h3_tap::H3Tap>()
                    .and_then(crate::h3_tap::H3Tap::print);
                crate::web_service::apply_quic_hello(&mut s, ext);
                let mut so = crate::fp_v21::ServerObserved {
                    user_agent: Some(ua.into()),
                    protocol: protocol.into(),
                    decoys_rendered: rendered,
                    ..Default::default()
                };
                // The sniffer's record of the same QUIC hello (by its DCID).
                if let Some(hello) = ext.get::<std::sync::Arc<crate::quic_hello::QuicHello>>() {
                    so.ja4 = Some(hello.ja4q.clone());
                    so.alpn = hello.alpn.clone();
                    so.tls_semantic_issues = hello.semantic_issues;
                    so.tls_grease = Some(hello.tls_grease);
                    so.tls_marks = Some(hello.marks);
                }
                crate::web_service::apply_transport_observed(&mut so, ext, &uri, &headers);
                let (me, v21) = if rendered {
                    (
                        merge(s, Some(&rendered_chrome), true),
                        crate::fp_v21::score(&so, &worker),
                    )
                } else {
                    (
                        merge(s, None, true),
                        crate::fp_v21::score(&so, &crate::fp_v21::ClientObserved::default()),
                    )
                };
                (
                    transport_reasons(&me.reasons),
                    transport_reasons(&v21.reasons),
                )
            };
        let mut judged = std::collections::BTreeMap::<&str, usize>::new();
        let mut count = |found: &[String]| {
            for reason in found {
                *judged.entry(detection_signal(reason).code).or_default() += 1;
            }
        };
        let cases = uas.iter().map(|&ua| (ua, false)).chain([(CHROME, true)]);
        for (ua, rendered) in cases {
            for (n, bytes) in h2_prefaces.iter().enumerate() {
                for name in names {
                    let mut ext = extensions(name);
                    if let Some(bytes) = bytes {
                        ext.insert(crate::stack_fp::ConnPrefix::of(bytes));
                    }
                    let (me, v21) = judge(ua, "h2", &ext, rendered);
                    assert_eq!(
                        me, v21,
                        "h2 preface {n}, SNI {name:?} under {ua}, rendered {rendered}"
                    );
                    count(&me);
                }
            }
            for hello in quic_hellos.iter().map(Some).chain([None]) {
                for h3 in h3_prefaces.iter().map(Some).chain([None]) {
                    for name in &names[..2] {
                        let mut ext = extensions(*name);
                        if let Some(hello) = hello {
                            ext.insert(crate::quic_hello::tests::tapped(hello));
                        }
                        if let Some(h3) = h3 {
                            ext.insert(crate::h3_tap::tests::captured(h3));
                        }
                        let (me, v21) = judge(ua, "h3", &ext, rendered);
                        assert_eq!(
                            me, v21,
                            "QUIC hello {hello:?}, h3 preface {h3:?}, SNI {name:?} under {ua}, rendered {rendered}"
                        );
                        count(&me);
                    }
                }
            }
        }
        // Each kind of part was found, and the path behind a rendered page.
        for code in [
            "network.interception",
            "protocol.h2_fingerprint",
            "protocol.h3_fingerprint",
            "protocol.quic_fingerprint",
            "protocol.sni_host",
        ] {
            assert!(
                judged.get(code).is_some_and(|&n| n > 10),
                "{code}: {judged:?}"
            );
        }
    }

    /// The anonymity codes of a verdict, sorted: what both scorers must agree on.
    fn anonymity_codes(signals: &[DetectionSignal]) -> Vec<&'static str> {
        let mut codes: Vec<_> = signals
            .iter()
            .filter(|s| s.axis == Axis::Anonymity)
            .map(|s| s.code)
            .collect();
        codes.sort();
        codes
    }

    #[test]
    fn both_scorers_hold_an_mss_only_tunnel_finding_alike() {
        // The tunnel finding a clamped MSS alone gives (a `*_VPN` label under
        // its own OS's UA, else the reduced MTU), beside each corroborator
        // (every one `/me` has), beside none and beside what a carrier's own
        // tunnel shows too (a roaming SIM's detour RTT with the timezone
        // elsewhere, no QUIC, the timezone alone), an IPv6 path apart and a
        // WebRTC address beside the page's own UDP: `merge` and v21 give the
        // same finding with the same points, or neither does, and the same
        // anonymity.
        let uas = [
            CHROME,
            CHROME_MAC,
            CHROME_ANDROID,
            FIREFOX_LINUX,
            SAFARI_26,
            "curl/8.14.1",
        ];
        // No MSS a VPN app alone sends (`VPN_ONLY_MSS_V4`): those confirm
        // their label beside nothing.
        let syns = [
            ("WINDOWS_VPN", 1300),
            ("DARWIN_VPN", 1280),
            ("UNIX_VPN", 1380),
            ("TCP_VALID", 1360),
            ("SPARSE_SYN", 1360),
            ("WINDOWS_OK", 1460),
        ];
        type ServerObserved = crate::fp_v21::ServerObserved;
        fn reverse_name(s: &mut ServerSignals, so: &mut ServerObserved, name: &str) {
            let ptr = crate::rdns::Ptr {
                name: name.into(),
                class: crate::rdns::classify(name),
            };
            (s.rdns, so.rdns) = (Some(ptr.clone()), Some(ptr));
        }
        type ClientObserved = crate::fp_v21::ClientObserved;
        // The device's clock in the Gulf, in both reports.
        fn gulf_clock(c: &mut ClientSignals, cli: &mut ClientObserved) {
            c.locale.timezone = Some("Asia/Dubai".into());
            cli.timezone = "Asia/Dubai".into();
        }
        // The page's WebRTC addresses, in both reports.
        fn webrtc(c: &mut ClientSignals, cli: &mut ClientObserved, srflx: bool) {
            let ip = vec!["81.2.69.160".to_owned()];
            c.webrtc.public_ips = ip.clone();
            cli.webrtc_public_ips = ip.clone();
            if srflx {
                c.webrtc.srflx_candidates = ip.clone();
                cli.webrtc_srflx = ip;
            }
        }
        // What the visit shows beside the SYN; whether the page reported
        // (its timezone, its WebRTC addresses).
        type Beside = fn(
            &mut ServerSignals,
            &mut ServerObserved,
            &mut ClientSignals,
            &mut ClientObserved,
        ) -> bool;
        // (what, whether it confirms the clamp, how)
        let besides: [(&str, bool, Beside); 17] = [
            ("nothing", false, |_, _, _, _| false),
            ("no ASN record", true, |s, so, _, _| {
                (s.asn_unlisted, s.asn, s.asn_org) = (true, None, None);
                (so.asn_unlisted, so.asn) = (true, None);
                false
            }),
            ("a hosting exit", true, |s, so, _, _| {
                (s.datacenter, s.asn_org) = (true, Some("Datacamp Limited".into()));
                (so.datacenter, so.asn) = (true, Some("Datacamp Limited".into()));
                false
            }),
            ("a DNS leak", true, |s, so, _, _| {
                (s.dns_leak, so.dns_leak) = (true, true);
                false
            }),
            ("tunnel DNS", true, |s, so, _, _| {
                (s.dns_resolver_hosting, so.dns_resolver_hosting) = (true, true);
                false
            }),
            ("a VPN reverse name", true, |s, so, _, _| {
                reverse_name(s, so, "vpn-exit-7.example.net");
                false
            }),
            ("a hosting reverse name", true, |s, so, _, _| {
                reverse_name(s, so, "vps-1.vps.example.net");
                false
            }),
            // The rest of `/me`'s path evidence.
            ("a nearby exit", true, |s, so, _, _| {
                (s.hops, so.hops) = (Some(2), Some(2));
                false
            }),
            ("forwarding headers", true, |s, so, _, _| {
                s.proxy_headers = vec!["via".into()];
                so.proxy_headers = s.proxy_headers.clone();
                false
            }),
            ("a forwarded private client", true, |s, so, _, _| {
                s.proxy_headers = vec!["x-forwarded-for".into()];
                so.proxy_headers = s.proxy_headers.clone();
                (s.proxy_private_client, so.proxy_private_client) = (true, true);
                false
            }),
            ("a UDP egress elsewhere", true, |s, so, _, _| {
                (s.udp_egress, s.udp_egress_cc) = (Some("81.2.69.160".into()), Some("GB".into()));
                (so.udp.udp, so.udp.cc) = (s.udp_egress.clone(), s.udp_egress_cc.clone());
                false
            }),
            ("IPv6 from a hosting network", false, |s, so, _, _| {
                // `network.ipv6_leak`: a dual-stack detail, no clamp's proof.
                s.udp_egress_v6 = Some("2a01:4f8:c17:1::1".into());
                s.udp_egress_v6_cc = Some("DE".into());
                s.udp_egress_v6_asn = Some(24940);
                s.udp_egress_v6_org = Some("Hetzner Online GmbH".into());
                s.udp_egress_v6_hosting = true;
                (so.udp.asn, so.udp.asn_org) = (s.asn, s.asn_org.clone());
                so.udp.v6 = s.udp_egress_v6.clone();
                so.udp.v6_cc = s.udp_egress_v6_cc.clone();
                so.udp.v6_asn = s.udp_egress_v6_asn;
                so.udp.v6_org = s.udp_egress_v6_org.clone();
                so.udp.v6_hosting = true;
                false
            }),
            ("a WebRTC split", true, |_, _, c, cli| {
                webrtc(c, cli, true);
                true
            }),
            ("a WebRTC address beside our UDP", false, |s, so, c, cli| {
                // `WEBRTC_OWN_UDP_REASON`: a carrier's pooled address.
                s.udp_egress = Some(s.ip.clone());
                so.udp.udp = Some(so.ip.clone());
                webrtc(c, cli, true);
                true
            }),
            ("a detour RTT", false, |s, so, c, cli| {
                // 300 ms to a German address, far above its range, with the
                // device's clock in the Gulf: geo-RTT, its timezone bonus
                // and the locale finding.
                let (delta, reason) = crate::geo_rtt::rtt_penalty("DE", 300.0);
                (s.rtt_ms, s.geo_delta, s.geo_reason) = (Some(300.0), delta, reason.into());
                (so.rtt_ms, so.rtt_exact) = (Some(300.0), true);
                gulf_clock(c, cli);
                true
            }),
            ("no QUIC", false, |s, so, _, _| {
                s.h3_seen = false;
                (so.h3_available, so.h3_seen) = (true, false);
                false
            }),
            ("a timezone elsewhere", false, |_, _, c, cli| {
                gulf_clock(c, cli);
                true
            }),
        ];
        let tunnel = |reasons: &[String]| -> Vec<String> {
            reasons
                .iter()
                .filter(|r| {
                    matches!(
                        detection_signal(r).code,
                        "network.vpn_proxy" | "network.mtu"
                    )
                })
                .cloned()
                .collect()
        };
        let mut held = 0;
        for (label, mss) in syns {
            for ua in uas {
                for (beside, confirms, show) in besides {
                    let mut s = server(label, ua);
                    let (mtu, reduced) = mtu_from_mss(mss, s.ip.parse().unwrap());
                    (s.mss, s.mtu, s.mtu_reduced) = (Some(mss), Some(mtu), reduced);
                    let mut so = ServerObserved {
                        ip: s.ip.clone(),
                        geo_bucket: s.geo_cc.clone(),
                        protocol: "h2".into(),
                        user_agent: Some(ua.into()),
                        p0f_label: Some(label),
                        mss: Some(mss),
                        mss_exact: true,
                        fp_exact: true,
                        ..Default::default()
                    };
                    let mut c = real_browser_client();
                    let mut cli = ClientObserved::default();
                    let reported = show(&mut s, &mut so, &mut c, &mut cli);
                    let me = merge(s, reported.then_some(&c), true);
                    let v21 = crate::fp_v21::score(&so, &cli);
                    let found = tunnel(&me.reasons);
                    let case = format!("{label} at MSS {mss} under {ua} beside {beside}");
                    assert_eq!(found, tunnel(&v21.reasons), "{case}");
                    assert_eq!(found.is_empty(), !confirms || !reduced, "{case}");
                    let flags = |flags: &[&'static str]| {
                        let mut flags = flags.to_vec();
                        flags.sort();
                        flags
                    };
                    assert_eq!(
                        (me.anonymity, flags(&me.anonymity_flags)),
                        (v21.anonymity, flags(&v21.anonymity_flags)),
                        "{case}"
                    );
                    assert_eq!(
                        anonymity_codes(&me.signals),
                        anonymity_codes(&v21.signals),
                        "{case}"
                    );
                    if beside == "a detour RTT" {
                        assert_eq!(
                            anonymity_codes(&v21.signals),
                            [
                                "consistency.locale",
                                "network.geo_rtt",
                                "network.geo_rtt_timezone"
                            ],
                            "{case}"
                        );
                    }
                    held += found.len();
                }
            }
        }
        assert_eq!(held, 5 * uas.len() * 11, "{held}");
    }

    #[test]
    fn a_vpn_apps_own_mss_confirms_its_label_in_both_scorers() {
        // The WireGuard Android app's MTU 1280 (MSS 1240 over IPv4) and a
        // multihop WireGuard tunnel on a Linux desktop (1265) send an MSS no
        // known carrier clamp has: under its own OS's UA the `UNIX_VPN` label
        // is the finding beside nothing, in both scorers. Values beside them,
        // desktop WireGuard's 1340 beside a carrier's 1344, Apple's IKEv2 1280
        // (a carrier's too), the same tunnel over IPv6, a SYN of another OS
        // than the UA's and an MSS that is not the connection's own stay held;
        // so do the values under a Windows or Darwin SYN, which no known VPN
        // sends them from, while iPhones send 1240 there.
        const V4: &str = "203.0.113.10";
        const V6: &str = "2001:db8::10";
        const IPHONE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1";
        let cases = [
            ("UNIX_VPN", CHROME_ANDROID, V4, 1240, true, true),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1265, true, true),
            ("UNIX_VPN", FIREFOX_LINUX, V4, 1265, true, true),
            ("WINDOWS_VPN", CHROME, V4, 1240, true, false),
            ("WINDOWS_VPN", CHROME, V4, 1265, true, false),
            ("DARWIN_VPN", SAFARI_26, V4, 1265, true, false),
            ("DARWIN_VPN", IPHONE, V4, 1240, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1239, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1241, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1264, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1266, true, false),
            ("WINDOWS_VPN", CHROME, V4, 1340, true, false),
            ("DARWIN_VPN", SAFARI_26, V4, 1344, true, false),
            ("DARWIN_VPN", SAFARI_26, V4, 1280, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V6, 1240, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V6, 1220, true, false),
            ("WINDOWS_VPN", CHROME_MAC, V4, 1240, true, false),
            ("UNIX_VPN", CHROME_ANDROID, V4, 1240, false, false),
        ];
        for (label, ua, ip, mss, exact, confirmed) in cases {
            let mut s = server(label, ua);
            s.ip = ip.into();
            let (mtu, reduced) = mtu_from_mss(mss, ip.parse().unwrap());
            (s.mss, s.mtu, s.mtu_reduced) = (Some(mss), Some(mtu), reduced && exact);
            let so = crate::fp_v21::ServerObserved {
                ip: ip.into(),
                geo_bucket: s.geo_cc.clone(),
                protocol: "h2".into(),
                user_agent: Some(ua.into()),
                p0f_label: Some(label),
                mss: Some(mss),
                mss_exact: exact,
                fp_exact: true,
                ..Default::default()
            };
            let points = s.base_score;
            let me = merge(s, None, true);
            let v21 = crate::fp_v21::score(&so, &crate::fp_v21::ClientObserved::default());
            let case = format!("{label} at MSS {mss} from {ip} under {ua}, exact {exact}");
            for (scorer, signals, anonymity, flags) in [
                ("/me", &me.signals, me.anonymity, &me.anonymity_flags),
                ("v21", &v21.signals, v21.anonymity, &v21.anonymity_flags),
            ] {
                if confirmed {
                    assert_eq!(
                        anonymity_codes(signals),
                        ["network.vpn_proxy"],
                        "{scorer}: {case}"
                    );
                    assert_eq!(
                        (anonymity, flags.as_slice()),
                        (points, &["VPN"][..]),
                        "{scorer}: {case}"
                    );
                } else {
                    assert_eq!(
                        anonymity_codes(signals),
                        Vec::<&str>::new(),
                        "{scorer}: {case}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_address_with_no_asn_record_only_confirms_a_clamp() {
        // Weak tunnel evidence: beside a clamped MSS it is a finding of its own
        // and confirms the clamp in both scorers; beside a full-size MSS, or
        // none, it is no finding.
        let reason = detection_signal(NO_ASN_REASON);
        assert_eq!(
            (reason.code, reason.axis),
            ("network.no_asn", Axis::Anonymity)
        );
        assert!(corroborates_reduced_mtu(reason.code));
        assert_eq!(
            anonymity_of(&[(NO_ASN_POINTS, NO_ASN_REASON.into())]).1,
            ["no ASN record"]
        );
        for (label, mss, codes) in [
            (
                "UNIX_VPN",
                Some(1300),
                &["network.no_asn", "network.vpn_proxy"][..],
            ),
            ("UNIX_OK", Some(1460), &[][..]),
            ("UNKNOWN", None, &[][..]),
        ] {
            let mut s = server(label, CHROME_ANDROID);
            s.mss = mss;
            (s.mtu, s.mtu_reduced) = match mss {
                Some(m) => {
                    let (mtu, reduced) = mtu_from_mss(m, s.ip.parse().unwrap());
                    (Some(mtu), reduced)
                }
                None => (None, false),
            };
            (s.asn_unlisted, s.asn, s.asn_org) = (true, None, None);
            let so = crate::fp_v21::ServerObserved {
                ip: s.ip.clone(),
                geo_bucket: s.geo_cc.clone(),
                protocol: "h2".into(),
                user_agent: Some(CHROME_ANDROID.into()),
                p0f_label: mss.map(|_| label),
                mss,
                mss_exact: mss.is_some(),
                fp_exact: mss.is_some(),
                asn_unlisted: true,
                ..Default::default()
            };
            let me = merge(s, None, true);
            let v21 = crate::fp_v21::score(&so, &crate::fp_v21::ClientObserved::default());
            assert_eq!(anonymity_codes(&me.signals), codes, "{label}");
            assert_eq!(anonymity_codes(&v21.signals), codes, "{label}");
            assert_eq!(me.anonymity, v21.anonymity, "{label}");
            assert_eq!(
                me.anonymity,
                if codes.is_empty() { 0 } else { 30 },
                "{label}"
            );
        }
    }

    #[test]
    fn a_double_vpn_with_no_asn_record_reads_its_label_in_both_scorers() {
        // An Android Chrome through a double VPN whose exit has no ASN record,
        // over h2: a UNIX_VPN SYN at MSS 1240 (WireGuard), no QUIC, an RTT over
        // the exit country's band, the clock in Europe, no leak. The MSS and
        // the missing ASN record each corroborate the label.
        const VANADIUM: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36";
        for mss in [1240, 1300] {
            let mut s = server("UNIX_VPN", VANADIUM);
            s.ip = "198.41.0.4".into();
            let (mtu, _) = mtu_from_mss(mss, s.ip.parse().unwrap());
            (s.mss, s.mtu, s.mtu_reduced) = (Some(mss), Some(mtu), true);
            (s.asn_unlisted, s.asn, s.asn_org) = (true, None, None);
            (s.geo_cc, s.rtt_ms, s.h3_seen) = (Some("RO".into()), Some(250.0), false);
            let (geo_delta, geo_reason) = crate::geo_rtt::rtt_penalty("RO", 250.0);
            (s.geo_delta, s.geo_reason) = (geo_delta, geo_reason.into());
            let mut c = real_browser_client();
            c.locale.timezone = Some("Europe/Prague".into());
            let me = merge(s.clone(), Some(&c), true);
            let so = crate::fp_v21::ServerObserved {
                ip: s.ip.clone(),
                geo_bucket: Some("RO".into()),
                asn_unlisted: true,
                rtt_ms: Some(250.0),
                rtt_exact: true,
                mss: Some(mss),
                mss_exact: true,
                fp_exact: true,
                p0f_label: Some("UNIX_VPN"),
                protocol: "h2".into(),
                h3_available: true,
                alpn: vec!["h2".into()],
                user_agent: Some(VANADIUM.into()),
                ..Default::default()
            };
            let cli = crate::fp_v21::ClientObserved {
                timezone: "Europe/Prague".into(),
                ..Default::default()
            };
            let v21 = crate::fp_v21::score(&so, &cli);
            for (scorer, signals, anonymity, flags) in [
                ("/me", &me.signals, me.anonymity, &me.anonymity_flags),
                ("v21", &v21.signals, v21.anonymity, &v21.anonymity_flags),
            ] {
                let case = format!("{scorer} at MSS {mss}");
                assert_eq!(
                    anonymity_codes(signals),
                    [
                        "network.geo_rtt",
                        "network.no_asn",
                        "network.vpn_proxy",
                        "protocol.http3"
                    ],
                    "{case}"
                );
                // The tunnel group's 8 (no QUIC) becomes the label's 30.
                assert_eq!(anonymity, geo_delta + 30, "{case}");
                assert!(flags.contains(&"VPN"), "{case}: {flags:?}");
            }
        }
    }

    #[test]
    fn a_roaming_visit_holds_the_carrier_clamp_in_both_scorers() {
        // An Android Chrome on a UAE SIM roaming in Europe, home-routed, over
        // h2: a UNIX_VPN SYN at MSS 1380 (the carrier's clamp), a detour RTT,
        // no QUIC, the clock on Europe; no VPN. Neither scorer may take the
        // detour, its timezone bonus, the locale or the missing QUIC for
        // tunnel evidence.
        const VANADIUM: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36";
        const CARRIER: &str = "Example Mobile";
        let mut s = server("UNIX_VPN", VANADIUM);
        (s.mss, s.mtu, s.mtu_reduced) = (Some(1380), Some(1420), true);
        (s.asn, s.asn_org) = (Some(64496), Some(CARRIER.into()));
        (s.geo_cc, s.rtt_ms, s.h3_seen) = (Some("AE".into()), Some(320.0), false);
        let (geo_delta, geo_reason) = crate::geo_rtt::rtt_penalty("AE", 320.0);
        (s.geo_delta, s.geo_reason) = (geo_delta, geo_reason.into());
        let mut c = real_browser_client();
        c.locale.timezone = Some("Europe/Prague".into());
        let me = merge(s.clone(), Some(&c), true);
        let so = crate::fp_v21::ServerObserved {
            ip: s.ip.clone(),
            geo_bucket: Some("AE".into()),
            asn: Some(CARRIER.into()),
            rtt_ms: Some(320.0),
            rtt_exact: true,
            mss: Some(1380),
            mss_exact: true,
            fp_exact: true,
            p0f_label: Some("UNIX_VPN"),
            protocol: "h2".into(),
            h3_available: true,
            alpn: vec!["h2".into()],
            user_agent: Some(VANADIUM.into()),
            ..Default::default()
        };
        let cli = crate::fp_v21::ClientObserved {
            timezone: "Europe/Prague".into(),
            ..Default::default()
        };
        let v21 = crate::fp_v21::score(&so, &cli);
        for (scorer, signals, anonymity, flags) in [
            ("/me", &me.signals, me.anonymity, &me.anonymity_flags),
            ("v21", &v21.signals, v21.anonymity, &v21.anonymity_flags),
        ] {
            assert_eq!(
                anonymity_codes(signals),
                [
                    "consistency.locale",
                    "network.geo_rtt",
                    "network.geo_rtt_timezone",
                    "protocol.http3",
                ],
                "{scorer}"
            );
            assert_eq!(anonymity, 60, "{scorer}");
            assert!(
                !flags.iter().any(|f| *f == "VPN" || *f == "reduced MTU"),
                "{scorer}: {flags:?}"
            );
        }
    }

    #[test]
    fn only_a_hosting_exit_lifts_the_linux_vpn_label() {
        // `both_scorers_hold_an_mss_only_tunnel_finding_alike` holds v21 to
        // the same points.
        for (hosting, dns_leak, points) in [(true, false, 45), (false, true, 30)] {
            let mut s = server("UNIX_VPN", CHROME_ANDROID);
            (s.mss, s.mtu, s.mtu_reduced) = (Some(1380), Some(1420), true);
            (s.datacenter, s.dns_leak) = (hosting, dns_leak);
            assert_eq!(merge(s, None, true).anonymity, points, "hosting {hosting}");
        }
    }

    #[test]
    fn only_a_home_routed_phone_abroad_is_named_roaming() {
        // An Android phone on a UAE SIM with a European clock: the carrier's
        // clamp and a path slower than the UAE's own.
        const ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36";
        fn zone(c: &mut ClientSignals, tz: &str) {
            c.locale.timezone = Some(tz.into());
        }
        fn path(s: &mut ServerSignals, cc: &str, ms: f64) {
            s.geo_cc = Some(cc.into());
            (s.ws_tcp_rtt_ms, s.ws_net_rtt_ms, s.ws_rtt_ms) = (Some(ms), Some(ms), Some(ms));
        }
        type Change = fn(&mut ServerSignals, &mut ClientSignals);
        let cases: [(&str, Option<&str>, Change); 17] = [
            ("roaming", Some("CZ"), |_, _| {}),
            ("an iPad's desktop UA", Some("CZ"), |s, _| {
                s.final_label = "DARWIN_VPN".into();
                s.user_agent = Some(CHROME_MAC.into());
            }),
            ("at home", None, |_, c| zone(c, "Asia/Dubai")),
            ("a server's clock", None, |_, c| zone(c, "UTC")),
            ("at home by the path", None, |s, _| path(s, "AE", 125.0)),
            ("a clock out of the path's reach", None, |s, c| {
                path(s, "DE", 180.0);
                zone(c, "Australia/Sydney");
            }),
            ("no measured path", None, |s, _| s.ws_rtt_valid = false),
            ("a full MSS", None, |s, _| {
                (s.base_score, s.final_label) = (0, "UNIX_OK".into());
                s.base_reason = "Device: OK; Conn: clean".into();
                (s.mss, s.mtu, s.mtu_reduced) = (Some(1460), Some(1500), false);
            }),
            ("a hosting exit", None, |s, _| s.datacenter = true),
            ("a VPN app's MSS", None, |s, _| s.mss = Some(1240)),
            ("a foreign resolver", None, |s, _| s.dns_leak = true),
            ("a mouse", None, |_, c| c.media.pointer = "fine".into()),
            ("a laptop's UA", None, |s, _| {
                s.user_agent = Some(LINUX_CHROME.into())
            }),
            ("a stack no system claims", None, |s, _| {
                (s.base_score, s.final_label) = (0, "TCP_VALID".into());
                s.base_reason = "TCP stack valid; OS family uncertain".into();
            }),
            ("a desktop's CSS", None, |s, _| {
                s.css_pointer = Some("fine".into());
                s.css_small_screen = Some(false);
            }),
            // Still clean: a doubt too small to change the action.
            ("a replaced getter", None, |_, c| {
                c.contexts.reported = true;
                c.contexts.non_native = vec!["navigator.platform".into()];
            }),
            ("IPv6 through a hosting network", None, |s, _| {
                s.ip = "81.2.69.160".into();
                s.udp_egress_v6 = Some("2a01:4f8::1".into());
                (s.udp_egress_v6_asn, s.udp_egress_v6_hosting) = (Some(24940), true);
            }),
        ];
        for (case, roaming, change) in cases {
            let mut s = server("UNIX_VPN", ANDROID);
            (s.mss, s.mtu, s.mtu_reduced) = (Some(1380), Some(1420), true);
            (s.css_pointer, s.css_small_screen) = (Some("coarse".into()), Some(true));
            (s.rtt_exact, s.rtt_ms) = (false, None);
            (s.ws_rtt_valid, s.ws_rtt_connections, s.ws_rtt_samples) = (true, 3, 18);
            path(&mut s, "AE", 230.0);
            let mut c = phone_client();
            zone(&mut c, "Europe/Prague");
            change(&mut s, &mut c);
            let v = merge(s, Some(&c), true);
            assert_eq!(v.roaming, roaming, "{case}: {:?}", v.reasons);
            assert_eq!(v.action, "clean", "{case}: {:?}", v.reasons);
        }
    }

    #[test]
    fn both_scorers_read_a_foreign_syn_alike() {
        // A SYN of another OS than the UA's (a Linux stack under Windows
        // Chrome, with or without a clamped MSS) or a scanner-shaped one, and
        // the UA's own for contrast, as `merge` reads it with the page's
        // report: on a page a CSS engine laid out whose worker answered and
        // nothing names another identity, the relay (`network.tcp_relay`), or
        // with a TLS stack mismatch one interception that names it and confirms
        // the clamp; beside a view that names another OS, the spoofed UA,
        // counted once with it; with no worker, undecided, its points no block
        // modality nor the stack's. v21 reads it alike: the same anonymity
        // findings word for word, the same SYN finding and the same points in
        // the server's modality. (The client modalities differ by rules v21
        // does not have.)
        type ServerObserved = crate::fp_v21::ServerObserved;
        let syns = [
            ("UNIX_OK", 1460),
            ("UNIX_VPN", 1380),
            ("SPARSE_SYN", 1460),
            ("WINDOWS_OK", 1460),
            ("WINDOWS_VPN", 1380),
        ];
        let net = |modalities: &[(&'static str, u32)]| {
            modalities
                .iter()
                .find(|(m, _)| *m == "net")
                .map_or(0, |&(_, p)| p)
        };
        let anonymity_reasons = |signals: &[DetectionSignal]| {
            let mut found: Vec<String> = signals
                .iter()
                .filter(|s| s.axis == Axis::Anonymity)
                .map(|s| s.message.clone())
                .collect();
            found.sort();
            found
        };
        let mut seen = std::collections::BTreeMap::<&str, usize>::new();
        for (label, mss) in syns {
            let (_, syn_reason, final_label) =
                crate::web_service::verdict_inputs(label, Some(CHROME));
            for page in ["rendered", "no worker", "no decoys"] {
                for against in ["nothing", "platform", "webdriver", "permission"] {
                    for tls in [false, true] {
                        let mut s = server(label, CHROME);
                        let (mtu, reduced) = mtu_from_mss(mss, s.ip.parse().unwrap());
                        (s.mss, s.mtu, s.mtu_reduced) = (Some(mss), Some(mtu), reduced);
                        let mut so = ServerObserved {
                            ip: s.ip.clone(),
                            geo_bucket: s.geo_cc.clone(),
                            protocol: "h2".into(),
                            alpn: vec!["h2".into(), "http/1.1".into()],
                            h3_seen: true,
                            h3_available: true,
                            user_agent: Some(CHROME.into()),
                            p0f_label: Some(label),
                            mss: Some(mss),
                            mss_exact: true,
                            fp_exact: true,
                            decoys_rendered: true,
                            ..Default::default()
                        };
                        let mut c = agreeing_windows_chrome();
                        let mut cli = crate::fp_v21::ClientObserved {
                            ua: CHROME.into(),
                            platform: "Win32".into(),
                            media_codecs_worker: "110101".into(),
                            ..Default::default()
                        };
                        if tls {
                            s.tls_grease = Some(false);
                            (so.ja4, so.tls_grease) = (s.ja4.clone(), Some(false));
                        }
                        match page {
                            "no worker" => {
                                c.contexts.worker = None;
                                cli.media_codecs_worker.clear();
                            }
                            "no decoys" => {
                                s.honeypot_loaded = 0;
                                (so.decoys_rendered, so.decoys_against) = (false, true);
                            }
                            _ => {}
                        }
                        match against {
                            "platform" => {
                                c.js.platform = Some("Linux x86_64".into());
                                cli.platform = "Linux x86_64".into();
                            }
                            "webdriver" => (c.js.webdriver, cli.webdriver) = (true, true),
                            "permission" => {
                                (c.js.permission_anomaly, cli.permission_anomaly) = (true, true)
                            }
                            _ => {}
                        }
                        let me = merge(s, Some(&c), true);
                        let v21 = crate::fp_v21::score(&so, &cli);
                        let case =
                            format!("{label} at MSS {mss}, {page}, {against}, TLS mismatch {tls}");
                        let flags = |flags: &[&'static str]| {
                            let mut flags = flags.to_vec();
                            flags.sort();
                            flags
                        };
                        assert_eq!(
                            (me.anonymity, flags(&me.anonymity_flags)),
                            (v21.anonymity, flags(&v21.anonymity_flags)),
                            "{case}"
                        );
                        assert_eq!(
                            anonymity_reasons(&me.signals),
                            anonymity_reasons(&v21.signals),
                            "{case}"
                        );
                        let syn = |reasons: &[String]| reasons.iter().any(|r| r == syn_reason);
                        assert_eq!(syn(&me.reasons), syn(&v21.reasons), "{case}");
                        assert_eq!(net(&me.modalities), net(&v21.modalities), "{case}");
                        let codes = anonymity_codes(&v21.signals);
                        let foreign = foreign_syn_label(final_label);
                        let relay = foreign
                            && page == "rendered"
                            && matches!(against, "nothing" | "permission");
                        let collapse = page == "rendered"
                            && tls
                            && against == "nothing"
                            && (relay || !foreign);
                        assert_eq!(
                            (
                                codes.contains(&"network.tcp_relay"),
                                codes.contains(&"network.interception")
                            ),
                            (relay && !collapse, collapse),
                            "{case}: {codes:?}"
                        );
                        assert_eq!(syn(&v21.reasons), foreign && !relay, "{case}");
                        if relay && tls && against == "nothing" {
                            // The clamp beside the interceptor's own SYN.
                            assert_eq!(codes.contains(&"network.mtu"), reduced, "{case}");
                        }
                        for code in codes {
                            *seen.entry(code).or_default() += 1;
                        }
                        if foreign && page == "no worker" && against == "nothing" {
                            // Undecided: no block modality, as `merge`.
                            assert!(v21.modalities.is_empty(), "{case}: {:?}", v21.modalities);
                            assert_eq!(v21.gated, v21.bot_score >= 80, "{case}");
                            assert_eq!(me.gated, v21.gated, "{case}");
                        }
                    }
                }
            }
        }
        assert_eq!(
            seen,
            std::collections::BTreeMap::from([
                ("network.interception", 5),
                ("network.mtu", 1),
                ("network.tcp_relay", 9),
            ])
        );
    }

    #[test]
    fn a_vpn_visit_through_a_hosting_exit_reads_alike_in_both_scorers() {
        // Brave on a Mac behind a VPN exit in a hosting network: a DARWIN_VPN
        // SYN at MSS 1280, an RTT over the country's band, no QUIC. Both hold
        // the label's `network.vpn_proxy` (45) beside the hosting exit, not
        // v21's reduced MTU (6).
        const BRAVE_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";
        let mut s = server("DARWIN_VPN", BRAVE_MAC);
        (s.mss, s.mtu, s.mtu_reduced) = (Some(1280), Some(1320), true);
        (s.datacenter, s.asn, s.asn_org) = (true, Some(64496), Some("Example Hosting".into()));
        (s.geo_cc, s.rtt_ms, s.h3_seen) = (Some("AT".into()), Some(190.0), false);
        let (geo_delta, geo_reason) = crate::geo_rtt::rtt_penalty("AT", 190.0);
        (s.geo_delta, s.geo_reason) = (geo_delta, geo_reason.into());
        let mut c = real_browser_client();
        c.locale.timezone = Some("Asia/Dubai".into());
        let me = merge(s.clone(), Some(&c), true);
        let so = crate::fp_v21::ServerObserved {
            ip: s.ip.clone(),
            geo_bucket: Some("AT".into()),
            asn: Some("Example Hosting".into()),
            datacenter: true,
            rtt_ms: Some(190.0),
            rtt_exact: true,
            mss: Some(1280),
            mss_exact: true,
            fp_exact: true,
            p0f_label: Some("DARWIN_VPN"),
            protocol: "h2".into(),
            h3_available: true,
            alpn: vec!["h2".into()],
            user_agent: Some(BRAVE_MAC.into()),
            ..Default::default()
        };
        let cli = crate::fp_v21::ClientObserved {
            timezone: "Asia/Dubai".into(),
            ..Default::default()
        };
        let v21 = crate::fp_v21::score(&so, &cli);
        assert_eq!(
            anonymity_codes(&me.signals),
            [
                "consistency.locale",
                "network.datacenter",
                "network.geo_rtt",
                "network.geo_rtt_timezone",
                "network.vpn_proxy",
                "protocol.http3",
            ]
        );
        assert_eq!(anonymity_codes(&v21.signals), anonymity_codes(&me.signals));
        assert_eq!((me.anonymity, v21.anonymity), (97, 97), "{:?}", v21.reasons);
        assert!(
            v21.reasons.iter().any(|r| r == "Apple VPN"),
            "{:?}",
            v21.reasons
        );
    }

    #[test]
    fn a_direct_visit_is_judged_by_its_servers_own_bands() {
        // A direct visit from Czechia to a Kuala Lumpur host, the clock on
        // another continent. Mumbai's Czech band (110-170) would read its RTT
        // above range and the clock as far away; the host's own bands leave the
        // clock against the country alone, in both scorers.
        use crate::geo_rtt::{ServerLocation, at_location};
        const CHROME_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";
        let mut s = server("DARWIN_OK", CHROME_MAC);
        (s.geo_cc, s.rtt_exact) = (Some("CZ".into()), false);
        (s.ws_rtt_valid, s.ws_rtt_connections, s.ws_rtt_samples) = (true, 3, 18);
        (s.ws_tcp_rtt_ms, s.ws_net_rtt_ms, s.ws_rtt_ms) = (Some(183.8), Some(184.0), Some(184.0));
        let mut c = real_browser_client();
        c.locale.timezone = Some("Asia/Dubai".into());
        let so = crate::fp_v21::ServerObserved {
            ip: s.ip.clone(),
            geo_bucket: Some("CZ".into()),
            fp_exact: true,
            p0f_label: Some("DARWIN_OK"),
            protocol: "h2".into(),
            user_agent: Some(CHROME_MAC.into()),
            ws_rtt_valid: true,
            ws_rtt_samples: 18,
            ws_rtt_connections: 3,
            ws_tcp_rtt_ms: Some(183.8),
            ws_net_rtt_ms: Some(184.0),
            ws_rtt_ms: Some(184.0),
            ..Default::default()
        };
        let cli = crate::fp_v21::ClientObserved {
            timezone: "Asia/Dubai".into(),
            ..Default::default()
        };
        let codes = |at| {
            at_location(at, || {
                let me = merge(s.clone(), Some(&c), true);
                let v21 = crate::fp_v21::score(&so, &cli);
                assert_eq!(anonymity_codes(&v21.signals), anonymity_codes(&me.signals));
                anonymity_codes(&me.signals)
            })
        };
        assert_eq!(
            codes(Some(ServerLocation::Mumbai)),
            [
                "consistency.locale",
                "network.geo_rtt",
                "network.geo_rtt_timezone"
            ]
        );
        assert_eq!(
            codes(Some(ServerLocation::KualaLumpur)),
            ["consistency.locale"]
        );
    }

    #[test]
    fn captured_firefox_hellos_score_nothing_under_their_own_ua() {
        for h in crate::stack_fp::captured::HELLOS {
            if h.family != Some(crate::stack_fp::Family::Firefox) {
                continue;
            }
            let ch = h.parse();
            let mut s = server("UNIX_OK", h.ua);
            s.ja4 = Some(crate::tls_fp::ja4(&ch).0);
            s.tls_grease = Some(ch.has_grease);
            s.tls_alpn = ch.alpns.clone();
            s.tls_semantic_issues = ch.semantic_issues;
            s.tls_client_hello_bytes = Some(ch.hello_len as u16);
            s.tls_marks = Some(ch.marks());
            s.tls_non_chromium_suites = crate::stack_fp::non_chromium_suites(ch.ciphers.clone());
            if !ch.alpns.iter().any(|p| p == "h2") {
                s.protocol = "h1";
            }
            assert!(s.expected_h3, "{}", h.name);
            assert_eq!(grease_rule(&s).0, 0, "{}", h.name);
            assert_eq!(tls_semantic_penalty(&s).0, 0, "{}", h.name);
            // A TLS 1.2 cap is a pref the version rule cannot tell from a
            // downgrading proxy; the library marks pass it.
            let capped = h.name == "firefox158_tls12";
            assert_eq!(
                version_rule(&s).0,
                if capped { 12 } else { 0 },
                "{}",
                h.name
            );
            let v = merge(s.clone(), None, true);
            assert_eq!(
                tls_codes(&v),
                usize::from(capped),
                "{}: {:?}",
                h.name,
                v.reasons
            );
            assert!(
                !v.reasons.iter().any(|r| r.contains("not Firefox's")),
                "{}: {:?}",
                h.name,
                v.reasons
            );
            // The same hello under a Chrome UA: no GREASE is what gives it away
            // (Firefox 158's suites are Chromium's).
            s.user_agent = Some(CHROME.into());
            s.expected_h3 = ua_expects_h3(s.user_agent.as_deref());
            assert_eq!(grease_rule(&s).0, 20, "{}", h.name);
        }
    }

    #[test]
    fn fabricated_screen_geometry_flags() {
        let mut c = ClientSignals::default();
        // Available area larger than the physical screen — impossible on a real
        // browser.
        c.screen.width = 1280;
        c.screen.height = 720;
        c.screen.avail_width = 1920; // > width
        c.screen.avail_height = 1080;
        c.screen.device_pixel_ratio = 1.0;
        let (delta, reasons) = score_screen(&c.screen, true);
        assert!(delta >= 8, "delta {delta}");
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("exceeds physical screen"))
        );
    }

    #[test]
    fn zero_screen_and_dpr_flag() {
        let sc = Screen {
            inner_width: 800, // reported, but physical screen is 0×0
            ..Default::default()
        };
        let (delta, reasons) = score_screen(&sc, true);
        assert!(delta >= 16, "delta {delta}"); // zero-dim (10) + dpr<=0 (6)
        assert!(reasons.iter().any(|r| r.contains("zero/invalid")));
        assert!(reasons.iter().any(|r| r.contains("devicePixelRatio")));
    }

    #[test]
    fn healthy_screen_scores_zero() {
        let sc = Screen {
            width: 2560,
            height: 1440,
            avail_width: 2560,
            avail_height: 1400, // taskbar
            inner_width: 2400,
            inner_height: 1300,
            device_pixel_ratio: 2.0,
            ..Default::default()
        };
        assert_eq!(score_screen(&sc, true).0, 0);
    }

    #[test]
    fn no_screen_data_is_neutral() {
        // Nothing reported -> no score even for a browser UA.
        assert_eq!(score_screen(&Screen::default(), true).0, 0);
    }

    #[test]
    fn empty_languages_flags_headless() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = ClientSignals::default(); // languages empty, language none
        c.js.reported = true;
        let (delta, reasons) = score_client(&c, &s);
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("navigator.languages empty"))
        );
        assert!(delta >= 8);
    }

    #[test]
    fn browser_language_is_never_a_locale_finding() {
        // A Russian speaker on a Dubai IP with a Dubai clock: a traveller.
        let mut s = server("WINDOWS_OK", CHROME);
        s.geo_cc = Some("AE".into());
        let mut c = real_browser_client();
        c.locale.timezone = Some("Asia/Dubai".into());
        c.locale.languages = vec!["ru-RU".into(), "ru".into()];
        c.js.languages = vec!["ru-RU".into()];
        let v = merge(s.clone(), Some(&c), true);
        assert!(
            !v.signals.iter().any(|g| g.code == "consistency.locale"),
            "{:?}",
            v.reasons
        );
        // A home clock on a foreign IP is a VPN tell.
        c.locale.timezone = Some("Europe/Moscow".into());
        let v = merge(s, Some(&c), true);
        assert!(
            v.reasons.iter().any(|r| r.starts_with("Timezone region")),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn utc_timezone_is_judged_once() {
        // A UTC browser far from its IP, with an extreme geo-RTT: the UTC rule
        // scores the timezone, and neither the timezone-vs-IP rule nor the RTT
        // bonus scores it a second time.
        let timezone_arms = ["Timezone region", "remote browser timezone"];
        for cc in ["DE", "JP", "US", "BR", "IN", "RU", "AU", "ZA", "AE"] {
            for lang in ["en-US", "de-DE", "ja-JP", "ru-RU", "zh-CN", "pt-BR"] {
                let mut s = server("WINDOWS_OK", CHROME);
                s.geo_cc = Some(cc.into());
                s.rtt_exact = true;
                s.rtt_ms = Some(900.0); // above every country's ceiling
                let mut c = real_browser_client();
                c.locale.timezone = Some("UTC".into());
                c.locale.tz_offset_min = 0;
                c.locale.languages = vec![lang.into()];
                c.js.languages = vec![lang.into()];
                let reasons: Vec<String> = client_findings(&c, &s)
                    .into_iter()
                    .flat_map(|(_, r)| r)
                    .collect();
                assert!(
                    reasons.iter().any(|r| r.starts_with("Timezone UTC")),
                    "{cc} {lang}: {reasons:?}"
                );
                assert!(
                    !reasons
                        .iter()
                        .any(|r| timezone_arms.iter().any(|a| r.contains(a))),
                    "{cc} {lang}: {reasons:?}"
                );
                assert!(!crate::locale::timezone_country_mismatch("UTC", cc));
            }
        }
    }

    // =======================================================================
    // End-to-end client scenarios: drive the real `merge` pipeline with inputs
    // representative of each client class and assert the fused verdict + action.
    // These are the "correct result" regression guards.
    // =======================================================================

    /// A realistic *clean* desktop-browser client payload (the kind a genuine
    /// Chrome/Firefox posts to `/me`).
    fn real_browser_client() -> ClientSignals {
        let mut c = ClientSignals::default();
        c.js.reported = true;
        c.js.languages = vec!["en-US".into(), "en".into()];
        c.js.language = Some("en-US".into());
        c.js.hardware_concurrency = 8;
        c.js.device_memory = 8.0;
        c.js.plugins = 3;
        c.js.pdf_viewer_enabled = Some(true);
        c.storage.opfs = true;
        c.storage.sync_access = true;
        c.screen = Screen {
            width: 2560,
            height: 1440,
            avail_width: 2560,
            avail_height: 1400,
            device_pixel_ratio: 2.0,
            color_depth: 24,
            inner_width: 2400,
            inner_height: 1300,
            outer_width: 2400,
            outer_height: 1395,
        };
        c.assets = Assets {
            total: 5,
            loaded: 5,
            failed: 0,
            avg_ms: 28.0,
            page_hidden: false,
        };
        c.media = MediaSignals {
            reported: true,
            pointer: "fine".into(),
            any_pointer: vec!["fine".into()],
            hover: "hover".into(),
            any_hover: true,
            device_width: 2560,
            device_height: 1440,
            dpr_match: Some(true),
            ..MediaSignals::default()
        };
        c.webgl = WebGl {
            reported: true,
            vendor: "Google Inc. (NVIDIA)".into(),
            renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)".into(),
            params: "16384|16384|16384|16384x16384|16|16|WebGL GLSL ES 1.0".into(),
            shader: String::new(),
            patched: false,
        };
        c
    }

    const ANDROID_PHONE: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Mobile Safari/537.36";

    fn codes_of(v: &MeVerdict) -> Vec<&'static str> {
        v.signals
            .iter()
            .map(|s| s.code)
            .filter(|c| *c != "none")
            .collect()
    }

    #[test]
    fn lazy_trap_flags_only_a_visible_scripted_page_in_a_lazy_capable_browser() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.honeypot_trap = true;
        let c = real_browser_client();
        let clean = merge(server("WINDOWS_OK", CHROME), Some(&c), true).score;
        assert_eq!(clean, 1);
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(v.score, 20);
        assert_eq!(codes_of(&v), ["behavior.decoy_trap"]);
        assert_eq!(v.signals[0].category, "behavior");

        // A page loaded in a background tab: Chrome loaded every lazy image.
        let mut hidden = c.clone();
        hidden.assets.page_hidden = true;
        assert_eq!(merge(s.clone(), Some(&hidden), true).score, clean);
        // No probe report: scripting may have been off, which loads lazy images.
        assert!(!codes_of(&merge(s.clone(), None, true)).contains(&"behavior.decoy_trap"));
        // Engines without native lazy loading fetch it like any other image.
        let mut old = s.clone();
        old.user_agent = Some(CHROME.replace("Chrome/143.0", "Chrome/76.0"));
        assert!(!codes_of(&merge(old, Some(&c), true)).contains(&"behavior.decoy_trap"));
        // The first paint (no enforcement) never scores decoys.
        assert!(!codes_of(&merge(s, Some(&c), false)).contains(&"behavior.decoy_trap"));
    }

    #[test]
    fn exclusive_css_beacons_are_a_decoy_fetch_even_without_the_probe() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.honeypot_css_conflict = true;
        s.css_pointer = None;
        s.css_small_screen = None;
        let v = merge(s, None, true);
        assert!(
            codes_of(&v).contains(&"behavior.decoy_trap"),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn decoys_without_a_pointer_beacon_are_judged_in_shadow_only() {
        let mut c = real_browser_client();
        c.hp_token = Some("0123456789abcdef0123456789abcdef".into());
        let shadow = |s: &ServerSignals, c: Option<&ClientSignals>, enforce: bool| {
            merge(s.clone(), c, enforce).shadow
        };
        // A laid-out page: its one pointer beacon came.
        let rendered = server("WINDOWS_OK", CHROME);
        assert_eq!(
            shadow(&rendered, Some(&c), true),
            [(DECOY_NO_POINTER, false)]
        );

        // Every required image, but no CSS evaluated: the flag, nothing else.
        let mut text = rendered.clone();
        text.css_pointer = None;
        text.css_small_screen = None;
        let v = merge(text.clone(), Some(&c), true);
        assert_eq!(v.shadow, [(DECOY_NO_POINTER, true)]);
        let base = merge(rendered.clone(), Some(&c), true);
        assert_eq!(
            (v.score, v.action, &v.reasons, v.anonymity),
            (base.score, base.action, &base.reasons, base.anonymity)
        );
        assert_eq!(v.modalities, base.modalities);
        // Not in the /me JSON.
        assert!(serde_json::to_value(&v).unwrap().get("shadow").is_none());
        // The page's word that it was hidden does not excuse it: hidden and
        // prerendered pages request the beacon too.
        let mut hidden = c.clone();
        hidden.assets.page_hidden = true;
        assert_eq!(
            shadow(&text, Some(&hidden), true),
            [(DECOY_NO_POINTER, true)]
        );
        let mut firefox = text.clone();
        firefox.user_agent =
            Some("Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0".into());
        firefox.expected_h3 = ua_expects_h3(firefox.user_agent.as_deref());
        assert_eq!(shadow(&firefox, Some(&c), true), [(DECOY_NO_POINTER, true)]);

        // Not judged: the first paint, a request without the page's report
        // or its token (the address's latest page, counts only), a required
        // image missing or still on its way, a page whose token the server
        // never saw, the trap or two pointer beacons (scored already), a UA
        // without trusted lazy loading or HTTP/3.
        assert!(shadow(&text, Some(&c), false).is_empty());
        assert!(shadow(&text, None, true).is_empty());
        for token in [None, Some(String::new())] {
            let mut tokenless = c.clone();
            tokenless.hp_token = token;
            assert!(shadow(&text, Some(&tokenless), true).is_empty());
        }
        let not_judged = |change: &dyn Fn(&mut ServerSignals)| {
            let mut s = text.clone();
            change(&mut s);
            shadow(&s, Some(&c), true).is_empty()
        };
        assert!(not_judged(&|s| s.honeypot_loaded = 4));
        assert!(not_judged(&|s| s.honeypot_loaded = 0));
        assert!(not_judged(
            &|s| (s.honeypot_loaded, s.honeypot_total) = (0, 1)
        ));
        assert!(not_judged(
            &|s| (s.honeypot_loaded, s.honeypot_total) = (0, 0)
        ));
        assert!(not_judged(&|s| s.honeypot_trap = true));
        assert!(not_judged(&|s| s.honeypot_css_conflict = true));
        assert!(not_judged(&|s| {
            s.user_agent = Some(CHROME.replace("Chrome/143.0", "Chrome/79.0"))
        }));
        assert!(not_judged(&|s| {
            s.user_agent = Some(SAFARI_MAC.into());
            s.expected_h3 = ua_expects_h3(Some(SAFARI_MAC));
        }));
    }

    #[test]
    fn css_beacons_contradicting_the_user_agent_device() {
        // Headless Chrome evaluates `pointer` as none.
        let mut headless = server("WINDOWS_OK", CHROME);
        headless.css_pointer = Some("none".into());
        let v = merge(headless.clone(), None, true);
        assert_eq!(
            codes_of(&v),
            ["consistency.input_device"],
            "{:?}",
            v.reasons
        );
        assert_eq!(v.signals[0].category, "browser");
        // Not on the first paint, and not for TVs or consoles.
        assert!(codes_of(&merge(headless.clone(), None, false)).is_empty());
        headless.user_agent = Some(format!("{CHROME} SmartTV"));
        assert!(codes_of(&merge(headless, None, true)).is_empty());

        // A phone UA from a desktop: fine pointer and a large screen.
        let input = |s: &ServerSignals| {
            codes_of(&merge(s.clone(), None, true)).contains(&"consistency.input_device")
        };
        let mut spoof = server("LINUX_OK", ANDROID_PHONE);
        spoof.css_pointer = Some("fine".into());
        spoof.css_small_screen = Some(false);
        assert!(input(&spoof));
        // A real phone: coarse pointer, or a phone-sized screen even with a mouse.
        spoof.css_pointer = Some("coarse".into());
        assert!(!input(&spoof));
        spoof.css_pointer = Some("fine".into());
        spoof.css_small_screen = Some(true);
        assert!(!input(&spoof));
    }

    #[test]
    fn phone_ua_without_any_touch_input_is_flagged_once() {
        let mut s = server("LINUX_OK", ANDROID_PHONE);
        s.css_pointer = None; // CSS beacons blocked: only the probe speaks
        s.css_small_screen = None;
        let mut c = real_browser_client();
        c.ua = None;
        c.js.max_touch_points = 0;
        let (delta, reasons) = score_media(&c, &s);
        assert_eq!(delta, 12, "{reasons:?}");
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.input_device"
        );

        // Any touch evidence clears it.
        c.js.max_touch_points = 5;
        assert_eq!(score_media(&c, &s).0, 0);
        c.js.max_touch_points = 0;
        c.media.pointer = "coarse".into();
        assert_eq!(score_media(&c, &s).0, 0);

        // When the server-verified beacons already flagged it, the probe adds nothing.
        c.media.pointer = "fine".into();
        s.css_pointer = Some("fine".into());
        s.css_small_screen = Some(false);
        assert_eq!(score_media(&c, &s).0, 0);
        let v = merge(s, Some(&c), true);
        assert_eq!(
            codes_of(&v)
                .iter()
                .filter(|c| **c == "consistency.input_device")
                .count(),
            1,
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn js_overridden_screen_values_disagree_with_css() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        assert_eq!(score_media(&c, &s).0, 0);
        // Rounding of a zoomed screen stays within tolerance.
        c.media.device_width = 2558;
        assert_eq!(score_media(&c, &s).0, 0);

        c.media.device_width = 1920; // injector set screen.width = 2560
        c.media.dpr_match = Some(false);
        let (delta, reasons) = score_media(&c, &s);
        assert_eq!(delta, 12, "{reasons:?}");
        assert!(
            reasons[0].contains("screen 2560x1440 vs CSS device 1920x1440"),
            "{reasons:?}"
        );
        assert!(reasons[0].contains("devicePixelRatio"), "{reasons:?}");
        assert_eq!(detection_signal(&reasons[0]).code, "consistency.css_media");

        // Brave farbles screen values; Firefox and Safari may spoof them.
        c.media.brave = true;
        assert_eq!(score_media(&c, &s).0, 0);
        c.media.brave = false;
        let mut firefox = s.clone();
        firefox.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
                .into(),
        );
        assert_eq!(score_media(&c, &firefox).0, 0);
        // Unsupported media features (-1) are not evidence.
        c.media.device_width = -1;
        c.media.device_height = -1;
        c.media.dpr_match = None;
        assert_eq!(score_media(&c, &s).0, 0);
        // An old probe without the media block stays neutral.
        c.media = MediaSignals::default();
        assert_eq!(score_media(&c, &s).0, 0);
    }

    /// A real phone as the server sees it: coarse pointer, phone-sized screen.
    fn phone_server() -> ServerSignals {
        let mut s = server("LINUX_OK", ANDROID_PHONE);
        s.css_pointer = Some("coarse".into());
        s.css_small_screen = Some(true);
        s
    }

    /// The probe of a real phone that has done nothing yet.
    fn phone_client() -> ClientSignals {
        let mut c = real_browser_client();
        c.js.max_touch_points = 5;
        c.media.pointer = "coarse".into();
        c.media.touch_events = true;
        c.interaction = Interaction {
            reported: true,
            viewport_height: 800,
            ..Interaction::default()
        };
        c
    }

    #[test]
    fn devtools_presses_score_on_desktop_chromium_only() {
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            devtools_presses: 1,
            viewport_height: 800,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &server("WINDOWS_OK", CHROME));
        assert_eq!(delta, 20, "{reasons:?}");
        assert!(reasons[0].contains("1 mouse press with"), "{reasons:?}");
        let signal = detection_signal(&reasons[0]);
        assert_eq!(
            (signal.code, signal.category),
            ("automation.devtools_input", "automation")
        );
        assert_eq!(axis_of(signal.code), Axis::Automation);
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0",
            "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
        ] {
            assert_eq!(
                score_interaction(&c, &server("WINDOWS_OK", ua)).0,
                20,
                "{ua}"
            );
        }
        // Firefox and every iOS browser have no sourceCapabilities; Android
        // mice report pressure 1.0. Chromium on headsets, HarmonyOS and TVs
        // takes input through its own layer, unmeasured.
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
            ANDROID_PHONE,
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (X11; Linux x86_64; Quest 3) AppleWebKit/537.36 (KHTML, like Gecko) OculusBrowser/38.4.0.0 SamsungBrowser/4.0 Chrome/134.0.0.0 VR Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) PicoBrowser/3.3.38 Chrome/105.0.5195.68 VR Safari/537.36",
            "Mozilla/5.0 (Phone; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1 Mobile",
            "Mozilla/5.0 (PC; OpenHarmony 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 ArkWeb/4.1.6.1",
            "Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/108.0.5359.211 Safari/537.36 WebAppManager",
        ] {
            assert_eq!(
                score_interaction(&c, &server("WINDOWS_OK", ua)).0,
                0,
                "{ua}"
            );
        }
        let s = server("WINDOWS_OK", CHROME);
        // A pen or a force-reporting pointer turns the count off.
        c.interaction.pressure_pointer = true;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction.pressure_pointer = false;
        c.interaction.devtools_presses = 0;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction.devtools_presses = 1;
        c.interaction.reported = false;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction = Interaction::default();
        assert_eq!(score_interaction(&c, &s).0, 0);
    }

    #[test]
    fn devtools_and_untrusted_are_separate_findings() {
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            untrusted: 1,
            untrusted_types: vec!["click".into()],
            devtools_presses: 2,
            viewport_height: 800,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &server("WINDOWS_OK", CHROME));
        assert_eq!(delta, 30, "{reasons:?}");
        let codes: Vec<&str> = reasons.iter().map(|r| detection_signal(r).code).collect();
        assert_eq!(
            codes,
            ["automation.synthetic_input", "automation.devtools_input"]
        );
        assert!(reasons[1].contains("2 mouse presses"), "{reasons:?}");
    }

    #[test]
    fn touch_screen_scrolled_without_touching_is_flagged_after_repeats() {
        let s = phone_server();
        let mut c = phone_client();
        // Finger-driven scrolling, page-explained scrolls, and one stray
        // no-input jump (iOS status bar, a screen reader) are all fine.
        c.interaction.scroll_touch = 9;
        c.interaction.scroll_other = 4;
        c.interaction.scroll_none = 1;
        c.interaction.scroll_none_px = 5_000;
        assert_eq!(score_interaction(&c, &s).0, 0);
        // Two long ones, or three of any length, are a script driving the page.
        c.interaction.scroll_none = 2;
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 12, "{reasons:?}");
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "behavior.touchless_scroll"
        );
        c.interaction.scroll_none_px = 900;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction.scroll_none = 3;
        assert_eq!(score_interaction(&c, &s).0, 12);

        // Desktops (no touch points) scroll by script for many legitimate reasons.
        c.js.max_touch_points = 0;
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", CHROME)).0, 0);
    }

    #[test]
    fn wheel_or_mouse_under_a_phone_ua_is_desktop_emulation() {
        let mut s = phone_server();
        let mut c = phone_client();
        c.interaction.wheel_events = 14;
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 12, "{reasons:?}");
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.input_device"
        );
        // A desktop UA with a mouse is just a desktop.
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", CHROME)).0, 0);
        // Already flagged by the touch check or the CSS beacons: the same root
        // cause counts once.
        c.js.max_touch_points = 0;
        c.media.touch_events = false;
        c.media.pointer = "fine".into();
        assert_eq!(score_interaction(&c, &s).0, 0);
        assert_eq!(score_media(&c, &s).0, 12);
        c = phone_client();
        c.interaction.mouse_moves = 3;
        assert_eq!(score_interaction(&c, &s).0, 12);
        s.css_pointer = Some("fine".into());
        s.css_small_screen = Some(false);
        assert_eq!(score_interaction(&c, &s).0, 0);
    }

    #[test]
    fn script_dispatched_input_events_are_automation() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.interaction.reported = true;
        c.interaction.untrusted = 2;
        c.interaction.untrusted_types = vec!["click".into(), "pointerdown".into()];
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 10);
        assert!(reasons[0].contains("click, pointerdown"), "{reasons:?}");
        let signal = detection_signal(&reasons[0]);
        assert_eq!(
            (signal.code, signal.category),
            ("automation.synthetic_input", "automation")
        );
        // An older probe without the block is neutral.
        c.interaction = Interaction::default();
        assert_eq!(score_interaction(&c, &s).0, 0);
    }

    #[test]
    fn untrusted_types_are_quoted_only_when_the_probe_listens_to_them() {
        // The types are client-sent: a forged one must not re-route the code
        // (a "no risk signals" type would make it `none`, which the log drops).
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.interaction.reported = true;
        c.interaction.untrusted = 1;
        c.interaction.untrusted_types = vec![
            "no risk signals".into(),
            "decoy".into(),
            "click".into(),
            "click".into(),
        ];
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 10);
        assert_eq!(
            reasons,
            ["Script-dispatched input events (isTrusted=false: click)"]
        );
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "automation.synthetic_input"
        );
        c.interaction.untrusted_types = vec!["no risk signals".into()];
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 10);
        assert_eq!(
            reasons,
            ["Script-dispatched input events (isTrusted=false: unknown)"]
        );
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "automation.synthetic_input"
        );
    }

    #[test]
    fn input_reasons_map_to_their_codes() {
        for (reason, code) in [
            (
                "Clicks sent through the DevTools protocol (1 mouse press with the button down reported pressure 0; mice and touchpads report 0.5)",
                "automation.devtools_input",
            ),
            (
                "Script-dispatched input events (isTrusted=false: click)",
                "automation.synthetic_input",
            ),
            (
                "Native getters replaced or imitated by script (navigator, window.chrome, input events): PointerEvent.pressure",
                "consistency.navigator_override",
            ),
        ] {
            assert_eq!(detection_signal(reason).code, code, "{reason}");
        }
    }

    #[test]
    fn user_activation_without_input_is_automation_under_chromium() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            activation_no_input: true,
            viewport_height: 947,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 15, "{reasons:?}");
        let signal = detection_signal(&reasons[0]);
        assert_eq!(
            (signal.code, signal.category, signal.axis),
            (
                "automation.activation_no_input",
                "automation",
                Axis::Automation
            )
        );

        // WebKit's evaluateJavaScript always carries a user gesture (every iOS
        // browser, CriOS included); an Android WebView app's
        // loadUrl("javascript:...") activates the page; Firefox is not measured.
        for ua in [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ] {
            assert_eq!(
                score_interaction(&c, &server("WINDOWS_OK", ua)).0,
                0,
                "{ua}"
            );
        }
        // Chrome on Android is not a WebView.
        let android = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", android)).0, 15);
        // Fail-open: no interaction block, or an older probe without the field.
        c.interaction.reported = false;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction = Interaction::default();
        assert_eq!(score_interaction(&c, &s).0, 0);
        let old: Interaction =
            serde_json::from_str(r#"{"reported": true, "viewport_height": 947}"#).unwrap();
        assert!(!old.activation_no_input);
    }

    #[test]
    fn an_attached_devtools_client_is_clean_alone_and_counts_once_with_its_clicks() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = agreeing_windows_chrome();
        c.js.devtools_client = true;
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(codes_of(&v), ["automation.devtools_client"]);
        assert_eq!((v.score, v.action), (20, "clean"), "{:?}", v.reasons);
        // The clicks it sends are the same fact.
        c.interaction = Interaction {
            reported: true,
            devtools_presses: 1,
            viewport_height: 800,
            ..Interaction::default()
        };
        let v = merge(s, Some(&c), true);
        assert_eq!(v.score, 20, "{:?}", v.reasons);
        // A developer's debugging proxy stays a path, not a bot.
        c.interaction = Interaction::default();
        let mut proxied = server("WINDOWS_OK", CHROME);
        proxied.tls_grease = Some(false);
        proxied.honeypot_loaded = 5;
        proxied.honeypot_total = 5;
        proxied.css_pointer = Some("fine".into());
        let v = merge(proxied.clone(), Some(&c), true);
        assert!(codes_of(&v).contains(&"network.interception"), "{v:?}");
        // A driver behind one: naming its client must not take its clicks away.
        c.interaction = Interaction {
            reported: true,
            devtools_presses: 1,
            viewport_height: 800,
            ..Interaction::default()
        };
        let named = merge(proxied.clone(), Some(&c), true);
        c.js.devtools_client = false;
        let unnamed = merge(proxied, Some(&c), true);
        assert_eq!((named.score, named.action), (unnamed.score, unnamed.action));
        assert_eq!((named.score, named.action), (40, "observe"));
        // An older probe says nothing.
        let old: JsLeaks = serde_json::from_str(r#"{"reported": true}"#).unwrap();
        assert!(!old.devtools_client);
    }

    #[test]
    fn a_shared_worker_names_the_browser_under_an_override() {
        const LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const QUEST: &str = "Mozilla/5.0 (X11; Linux x86_64; Quest 3) AppleWebKit/537.36 (KHTML, like Gecko) OculusBrowser/41.0 Chrome/140.0.0.0 VR Safari/537.36";
        let headless = LINUX.replace("Chrome/", "HeadlessChrome/");
        let edge_desktop = format!("{CHROME} Edg/155.0.0.0");
        for (ua, own, found) in [
            // Overridden by a driver (Playwright's userAgent option) or by
            // DevTools' device mode.
            (LINUX, headless.as_str(), Some("HeadlessChrome")),
            (CHROME, LINUX, Some("linux")),
            (ANDROID_PHONE, LINUX, Some("linux")),
            (ANDROID_PHONE, CHROME, Some("win")),
            // The browser's own word, an honest headless one, desktop mode on
            // Android (Chrome's and Edge's), other engines, no answer.
            (LINUX, LINUX, None),
            (headless.as_str(), headless.as_str(), None),
            (LINUX, ANDROID_PHONE, None),
            (ANDROID_PHONE, QUEST, None),
            (edge_desktop.as_str(), ANDROID_PHONE, None),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
                LINUX,
                None,
            ),
            (CHROME, "", None),
        ] {
            assert_eq!(overridden_browser(ua, own), found, "{ua} / {own}");
        }

        // A phone's identity over a desktop Linux: one finding for the page's
        // platform and the browser's own word, and it cancels a relay.
        let s = server("UNIX_OK", ANDROID_PHONE);
        let mut c = agreeing_windows_chrome();
        c.ua = Some(ANDROID_PHONE.into());
        let view = |ua: &str, platform: &str| NavigatorView {
            ua: ua.into(),
            platform: platform.into(),
            ..Default::default()
        };
        c.contexts.main = view(ANDROID_PHONE, "Linux armv81");
        c.contexts.worker = Some(view(ANDROID_PHONE, "Linux x86_64"));
        let (alone, _) = score_contexts(&c, &s);
        c.contexts.shared = Some(view(LINUX, "Linux x86_64"));
        let (points, reasons) = score_contexts(&c, &s);
        assert_eq!((alone, points, reasons.len()), (20, 45, 1), "{reasons:?}");
        assert!(reasons[0].ends_with("the browser itself is linux"));
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
        // A Windows SYN under it is the same lie about the OS, counted once.
        let mut both = c.clone();
        both.js.platform = Some("Linux armv81".into());
        both.js.ua_data_platform = Some("Android".into());
        both.contexts.worker = None;
        let named = merge(server("WINDOWS_OK", ANDROID_PHONE), Some(&both), true);
        assert!(codes_of(&named).contains(&"consistency.navigator_override"));
        both.contexts.shared = None;
        let unnamed = merge(server("WINDOWS_OK", ANDROID_PHONE), Some(&both), true);
        assert_eq!(named.score, unnamed.score, "{:?}", named.reasons);
        // The dedicated worker carries the override too: the shared one alone.
        c.contexts.worker = Some(view(ANDROID_PHONE, "Linux armv81"));
        let (points, reasons) = score_contexts(&c, &s);
        assert_eq!(points, 45);
        // DevTools' device mode is one session: its client adds nothing.
        c.js.devtools_client = true;
        let points_of = |c: &ClientSignals| {
            let found = client_findings(c, &s);
            let hit = found.iter().find(|(_, r)| r[0] == DEVTOOLS_CLIENT_REASON);
            hit.map(|(points, _)| *points)
        };
        assert_eq!(points_of(&c), Some(0));
        // Nobody opens a window on a headless browser.
        let phone = c.contexts.shared.replace(view(&headless, "Linux x86_64"));
        assert_eq!(points_of(&c), Some(20));
        c.contexts.shared = phone;
        let hit = Hit::new(points, reasons, "client");
        assert!(contradicts_its_identity(
            &hit,
            Some(&c),
            Some(ANDROID_PHONE)
        ));
    }

    #[test]
    fn a_replaced_webgl_renderer_is_judged_by_what_a_worker_draws_on() {
        const LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const NVIDIA: &str = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060, OpenGL 4.5)";
        const SWIFTSHADER: &str = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)";
        let gpu = |page: &str, worker: &str, ua: &str, brave: bool| {
            let mut c = ClientSignals::default();
            c.webgl = WebGl {
                reported: true,
                vendor: "Google Inc. (NVIDIA)".into(),
                renderer: page.into(),
                ..Default::default()
            };
            c.media.brave = brave;
            c.contexts.worker = Some(NavigatorView {
                webgl_renderer: worker.into(),
                ..Default::default()
            });
            let found = client_findings(&c, &server("UNIX_OK", ua));
            let gl = found
                .into_iter()
                .filter(|(_, r)| r.iter().any(|r| r.contains("WebGL")));
            gl.map(|(points, _)| points).sum::<u32>()
        };
        // Hiding a software GPU costs more than showing it (25).
        assert_eq!(gpu(NVIDIA, SWIFTSHADER, LINUX, false), 45);
        assert_eq!(gpu(SWIFTSHADER, SWIFTSHADER, LINUX, false), 25);
        // A privacy extension withholds the name: no other GPU is claimed, and
        // the one that draws still counts.
        assert_eq!(gpu("WebKit WebGL", NVIDIA, LINUX, false), 0);
        assert_eq!(gpu("WebKit WebGL", SWIFTSHADER, LINUX, false), 25);
        // The same GPU, no answer from the worker, Brave.
        assert_eq!(gpu(NVIDIA, NVIDIA, LINUX, false), 0);
        assert_eq!(gpu(NVIDIA, "", LINUX, false), 0);
        assert_eq!(gpu(NVIDIA, SWIFTSHADER, LINUX, true), 0);
        assert_eq!(
            detection_signal("WebGL renderer replaced in the page: a worker draws on another GPU")
                .code,
            "browser.gpu"
        );
        // A Mac under a Windows User-Agent: the worker's GPU and the SYN are
        // one lie about the OS (70), replacing the renderer another (20).
        let mut c = agreeing_windows_chrome();
        c.contexts.worker.as_mut().unwrap().webgl_renderer =
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)".into();
        let v = merge(server("DARWIN_OK", CHROME), Some(&c), true);
        assert_eq!(v.score, 90, "{:?}", v.reasons);
    }

    #[test]
    fn nodrivers_click_marker_is_a_driver_artifact_under_any_ua() {
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            driver_marker: true,
            viewport_height: 947,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &server("WINDOWS_OK", CHROME));
        assert_eq!(delta, 25, "{reasons:?}");
        let signal = detection_signal(&reasons[0]);
        assert_eq!(
            (signal.code, signal.category, signal.axis),
            ("automation.driver_marker", "automation", Axis::Automation)
        );
        // nodriver's script click: the marker beside the untrusted click.
        c.interaction.untrusted = 1;
        c.interaction.untrusted_types = vec!["click".into()];
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", CHROME)).0, 35);
        c.interaction.untrusted = 0;
        c.interaction.untrusted_types.clear();
        // Under any UA: a driver behind a Firefox or Safari UA still drew it.
        for ua in [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
        ] {
            assert_eq!(
                score_interaction(&c, &server("WINDOWS_OK", ua)).0,
                25,
                "{ua}"
            );
        }
        // Fail-open: an older probe without the field.
        let old: Interaction =
            serde_json::from_str(r#"{"reported": true, "viewport_height": 947}"#).unwrap();
        assert!(!old.driver_marker);
        c.interaction.reported = false;
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", CHROME)).0, 0);
    }

    #[test]
    fn no_grease_is_a_tell_only_under_a_chromium_ua() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.tls_grease = Some(false);
        assert_eq!(grease_rule(&s).0, 20);
        s.user_agent = Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
                .into(),
        );
        assert_eq!(grease_rule(&s).0, 0);
    }

    #[test]
    fn page_navigator_overridden_against_the_worker() {
        let s = server("WINDOWS_OK", CHROME);
        let view = |platform: &str, cores: i32| NavigatorView {
            ua: CHROME.into(),
            platform: platform.into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: cores,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        let mut c = real_browser_client();
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view("Win32", 8),
            worker: Some(view("Win32", 8)),
            non_native: Vec::new(),
        };
        assert_eq!(score_contexts(&c, &s).0, 0);

        // A stealth init script rewrote the page's navigator only.
        c.contexts.main = view("Win32", 16);
        c.contexts.worker = Some(view("Linux x86_64", 8));
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 20);
        assert!(
            reasons[0].contains("platform Win32 vs Linux x86_64"),
            "{reasons:?}"
        );
        assert!(reasons[0].contains("cores 16 vs 8"), "{reasons:?}");
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );

        // Brave farbles the core count, so only the platform speaks there.
        c.media.brave = true;
        c.contexts.worker = Some(view("Win32", 8));
        assert_eq!(score_contexts(&c, &s).0, 0);
        c.media.brave = false;

        // No worker answer: replaced getters still show.
        c.contexts.main = view("Win32", 8);
        c.contexts.worker = None;
        c.contexts.non_native = vec!["platform".into()];
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 15);
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
        c.contexts = Contexts::default();
        assert_eq!(score_contexts(&c, &s).0, 0);
    }

    #[test]
    fn an_ipad_s_desktop_mode_is_not_an_overridden_navigator() {
        let view = |platform: &str| NavigatorView {
            platform: platform.into(),
            ..Default::default()
        };
        let mut c = real_browser_client();
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view("MacIntel"),
            worker: Some(view("iPad")),
            non_native: Vec::new(),
        };
        // An iPad has a touch screen, and runs WebKit under every browser.
        for (touch, ua, points) in [(5, SAFARI_MAC, 0), (0, SAFARI_MAC, 20), (5, CHROME, 20)] {
            c.js.max_touch_points = touch;
            let s = server("DARWIN_OK", ua);
            assert_eq!(score_contexts(&c, &s).0, points, "{touch} {ua}");
        }
    }

    /// Chrome 155 (full and headless shell) without and with
    /// puppeteer-extra-plugin-stealth 2.11.2.
    const ENGINE_TO_STRING: &str = "Function.prototype.toString requires that 'this' be a Function";
    const STEALTH_TO_STRING: &str = "Cannot read properties of null (reading 'toString')";

    #[test]
    fn stealth_wrapped_to_string_differs_from_the_worker() {
        let view = |to_string_error: &str| NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: to_string_error.into(),
            ..Default::default()
        };
        let mut c = real_browser_client();
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view(ENGINE_TO_STRING),
            worker: Some(view(ENGINE_TO_STRING)),
            non_native: Vec::new(),
        };
        assert_eq!(score_native_patch(&c).0, 0);

        c.contexts.main = view(STEALTH_TO_STRING);
        let (delta, reasons) = score_native_patch(&c);
        assert_eq!(delta, 20);
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "automation.native_patch"
        );
        assert_eq!(axis_of("automation.native_patch"), Axis::Automation);
        // A client-reported message cannot re-code the finding.
        c.contexts.main = view("no risk signals decoy webrtc\nvpn");
        let (_, reasons) = score_native_patch(&c);
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "automation.native_patch"
        );
        assert!(!reasons[0].contains('\n'));

        // No worker, or a probe that predates the field: nothing to compare.
        c.contexts.worker = None;
        assert_eq!(score_native_patch(&c).0, 0);
        c.contexts.main = view(STEALTH_TO_STRING);
        c.contexts.worker = Some(view(""));
        assert_eq!(score_native_patch(&c).0, 0);
    }

    #[test]
    fn imitated_plugins_and_chrome_app_read_as_replaced_getters() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.contexts = Contexts {
            reported: true,
            non_native: vec!["plugins".into(), "mimeTypes".into(), "chrome.app".into()],
            ..Contexts::default()
        };
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 15);
        assert!(
            reasons[0].ends_with("plugins, mimeTypes, chrome.app"),
            "{reasons:?}"
        );
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
    }

    #[test]
    fn quoted_getter_names_and_navigator_values_keep_their_code() {
        // Both reasons quote client-sent text: a forged name or value must not
        // re-route them (to `none`, which the log drops, or to the anonymity
        // axis through "intercepting proxy").
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.contexts = Contexts {
            reported: true,
            non_native: vec!["no risk signals".into()],
            ..Contexts::default()
        };
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 15);
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
        let view = |timezone: &str| NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            timezone: timezone.into(),
            ..Default::default()
        };
        c.contexts.main = view("no risk signals decoy intercepting proxy");
        c.contexts.worker = Some(view("Europe/Berlin"));
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 20);
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
        // Nor can a quoted value borrow the anchored consent-click code.
        c.contexts.main = NavigatorView {
            ua: "Dismissed the privacy notice faster than a person can react".into(),
            ..view("Europe/Berlin")
        };
        let (delta, reasons) = score_contexts(&c, &s);
        assert_eq!(delta, 20);
        assert!(
            reasons[0].contains("Dismissed the privacy notice"),
            "{reasons:?}"
        );
        assert_eq!(
            detection_signal(&reasons[0]).code,
            "consistency.navigator_override"
        );
    }

    #[test]
    fn consent_click_faster_than_reaction_is_automation() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            fast_consent: 1,
            viewport_height: 947,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 10, "{reasons:?}");
        assert_eq!(
            reasons,
            [
                "Dismissed the privacy notice faster than a person can react (a pointer jumped onto \
                 the button and pressed it within 150 ms of the notice appearing; scripted click)"
            ]
        );
        let signal = detection_signal(&reasons[0]);
        assert_eq!(
            (signal.code, signal.category, signal.axis),
            ("automation.instant_click", "automation", Axis::Automation)
        );
        assert_eq!(axis_of(signal.code), Axis::Automation);
        assert_eq!(group_of(signal.code), None);
        // The page decides; the rule holds under any engine.
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", firefox)).0, 10);

        c.interaction.fast_consent = 0;
        assert_eq!(score_interaction(&c, &s), (0, Vec::new()));
        c.interaction.fast_consent = 1;
        c.interaction.reported = false;
        assert_eq!(score_interaction(&c, &s).0, 0);
        c.interaction = Interaction::default();
        assert_eq!(score_interaction(&c, &s).0, 0);
        // An older probe sends no such field.
        let old: Interaction =
            serde_json::from_str(r#"{"reported": true, "viewport_height": 947}"#).unwrap();
        assert_eq!(old.fast_consent, 0);
    }

    #[test]
    fn a_devtools_press_on_the_notice_counts_once() {
        // Puppeteer's click: the consent press is itself a pressure-0 press.
        // Playwright's (pressure 0.5) trips the consent rule alone.
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            devtools_presses: 1,
            fast_consent: 1,
            viewport_height: 947,
            ..Interaction::default()
        };
        let (delta, reasons) = score_interaction(&c, &s);
        assert_eq!(delta, 20, "{reasons:?}");
        let codes: Vec<&str> = reasons.iter().map(|r| detection_signal(r).code).collect();
        assert_eq!(
            codes,
            ["automation.devtools_input", "automation.instant_click"]
        );
        // Where the DevTools rule abstains, the consent click keeps its 10.
        c.interaction.pressure_pointer = true;
        assert_eq!(score_interaction(&c, &s).0, 10);
        let firefox =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
        c.interaction.pressure_pointer = false;
        assert_eq!(score_interaction(&c, &server("WINDOWS_OK", firefox)).0, 10);
    }

    #[test]
    fn consent_click_alone_stays_clean_and_never_blocks() {
        let mut c = real_browser_client();
        c.interaction = Interaction {
            reported: true,
            fast_consent: 1,
            viewport_height: 947,
            ..Interaction::default()
        };
        let v = merge(server("WINDOWS_OK", CHROME), Some(&c), true);
        assert_eq!(
            codes_of(&v),
            ["automation.instant_click"],
            "{:?}",
            v.reasons
        );
        assert_eq!(v.action, "clean", "{:?}", v.reasons);
        assert!(v.score <= 25, "{}", v.score);
        assert_eq!(v.anonymity, 0);
        // Piled on every other page-side automation tell, it is still one
        // modality: capped and gated below block.
        c.js.webdriver = true;
        c.interaction.devtools_presses = 1;
        c.interaction.untrusted = 1;
        c.interaction.activation_no_input = true;
        let v = merge(server("WINDOWS_OK", CHROME), Some(&c), true);
        assert!(
            codes_of(&v).contains(&"automation.instant_click"),
            "{:?}",
            v.reasons
        );
        assert_ne!(v.action, "block", "{} {:?}", v.score, v.reasons);
    }

    /// `MediaSource` bits of Chrome for Testing 155 (headless shell and full)
    /// and of snapshot Chromium r1725204 (158, built without proprietary
    /// codecs).
    const GOOGLE_CHROME_CODECS: &str = "110101";
    const CODECLESS_CHROMIUM: &str = "010001";
    const CHROME_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
    const CHROME_ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36";

    #[test]
    fn google_chrome_brand_needs_h264_and_aac_in_page_and_worker() {
        let fires = chromium_posing_as_chrome;
        let codecless = CODECLESS_CHROMIUM;
        for ua in [CHROME, CHROME_MAC, CHROME_ANDROID] {
            assert!(fires(true, ua, codecless, codecless), "{ua}");
        }
        for (page, worker) in [
            (GOOGLE_CHROME_CODECS, GOOGLE_CHROME_CODECS),
            // No MSE in the worker: nothing was measured.
            ("000000", "000000"),
            // AAC present.
            ("010101", "010101"),
            // H.264 present.
            ("110001", "110001"),
            // A page wrapper blocking avc1/mp4a (enhanced-h264ify, an init script).
            (codecless, GOOGLE_CHROME_CODECS),
            (GOOGLE_CHROME_CODECS, codecless),
            (codecless, ""),
            (codecless, "01000"),
            (codecless, "0100012"),
            (codecless, "01x001"),
        ] {
            assert!(!fires(true, CHROME, page, worker), "{page} {worker}");
        }
        assert!(!fires(false, CHROME, codecless, codecless));
        for ua in [
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ] {
            assert!(!fires(true, ua, codecless, codecless), "{ua}");
        }

        let signal = detection_signal(MEDIA_CODECS_REASON);
        assert_eq!(signal.code, "consistency.media_codecs");
        assert_eq!(signal.axis, Axis::Automation);
        assert_eq!(group_of(signal.code), None);
    }

    #[test]
    fn codecless_engine_under_the_chrome_brand_is_a_client_finding() {
        let codec_points = |c: &ClientSignals, s: &ServerSignals| -> u32 {
            client_findings(c, s)
                .iter()
                .filter(|(_, r)| r.iter().any(|x| x == MEDIA_CODECS_REASON))
                .map(|(p, _)| *p)
                .sum()
        };
        let mut s = server("WINDOWS_OK", CHROME);
        s.chrome_brand = true;
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            codecs: CODECLESS_CHROMIUM.into(),
            ..Default::default()
        };
        let mut c = real_browser_client();
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        assert_eq!(codec_points(&c, &s), 15);

        s.chrome_brand = false;
        assert_eq!(codec_points(&c, &s), 0);
        s.chrome_brand = true;
        c.contexts.reported = false;
        assert_eq!(codec_points(&c, &s), 0);
        c.contexts.reported = true;
        c.contexts.worker = None;
        assert_eq!(codec_points(&c, &s), 0);
    }

    #[test]
    fn a_codec_blocking_page_extension_is_no_navigator_override() {
        let s = server("WINDOWS_OK", CHROME);
        let view = |codecs: &str| NavigatorView {
            webgl_renderer: String::new(),
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            nan_byte: 0,
            codecs: codecs.into(),
        };
        let mut c = real_browser_client();
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view(CODECLESS_CHROMIUM),
            worker: Some(view(GOOGLE_CHROME_CODECS)),
            non_native: Vec::new(),
        };
        assert_eq!(score_contexts(&c, &s).0, 0);
    }

    fn os_fonts(checked: &str, present: bool) -> OsFonts {
        OsFonts {
            checked: checked.into(),
            present,
        }
    }

    #[test]
    fn os_fonts_conflict_needs_a_chromium_ua_naming_the_measured_os() {
        const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
        let missing_windows = os_fonts("windows", false);
        let missing_mac = os_fonts("mac", false);
        assert_eq!(
            os_fonts_conflict(CHROME, &missing_windows, false),
            Some(WINDOWS_FONTS_REASON)
        );
        assert_eq!(
            os_fonts_conflict(EDGE, &missing_windows, false),
            Some(WINDOWS_FONTS_REASON)
        );
        assert_eq!(
            os_fonts_conflict(CHROME_MAC, &missing_mac, false),
            Some(MAC_FONTS_REASON)
        );
        for (ua, fonts, handheld) in [
            (CHROME, os_fonts("windows", true), false),
            (CHROME_MAC, os_fonts("mac", true), false),
            (CHROME, os_fonts("", false), false),
            (CHROME, os_fonts("", true), false),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
                missing_windows.clone(),
                false,
            ),
            (SAFARI_26, missing_mac.clone(), false),
            (CHROME, missing_windows.clone(), true),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox One) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0",
                missing_windows.clone(),
                false,
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Puffin/10.2.0.51592AP",
                missing_windows.clone(),
                false,
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                missing_windows.clone(),
                false,
            ),
            (CHROME_MAC, missing_windows.clone(), false),
            (CHROME, missing_mac.clone(), false),
        ] {
            assert_eq!(
                os_fonts_conflict(ua, &fonts, handheld),
                None,
                "{ua} {fonts:?} {handheld}"
            );
        }

        for reason in [WINDOWS_FONTS_REASON, MAC_FONTS_REASON] {
            let signal = detection_signal(reason);
            assert_eq!(
                (signal.code, signal.category),
                ("consistency.os_fonts", "browser")
            );
            assert_eq!(axis_of(signal.code), Axis::Automation);
            assert_eq!(group_of(signal.code), None);
        }
    }

    #[test]
    fn missing_os_fonts_count_once_beside_the_platform_rules() {
        let fonts_points = |c: &ClientSignals, s: &ServerSignals| -> Vec<u32> {
            client_findings(c, s)
                .into_iter()
                .filter(|(_, r)| {
                    r.iter()
                        .any(|x| detection_signal(x).code == "consistency.os_fonts")
                })
                .map(|(p, _)| p)
                .collect()
        };
        let platform_fired = |c: &ClientSignals, s: &ServerSignals| {
            score_client(c, s)
                .1
                .iter()
                .any(|r| detection_signal(r).code == "consistency.platform")
        };
        let s = server("WINDOWS_OK", CHROME);
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        c.fonts = os_fonts("windows", false);
        assert_eq!(fonts_points(&c, &s), [15]);

        // navigator.platform says Linux: the platform rule says it already.
        let mut linux = c.clone();
        linux.js.platform = Some("Linux x86_64".into());
        assert!(fonts_points(&linux, &s).is_empty());
        assert!(platform_fired(&linux, &s));
        // UA-CH says Linux: the spoof rule fires.
        let mut spoof = c.clone();
        spoof.js.ua_data_platform = Some("Linux".into());
        assert!(fonts_points(&spoof, &s).is_empty());
        assert!(platform_fired(&spoof, &s));
        // sec-ch-ua-platform contradicts the UA (a server finding).
        let mut header = s.clone();
        header.ua_ch_platform_mismatch = true;
        assert!(fonts_points(&c, &header).is_empty());
        // An ARM platform (Edge on Android in desktop mode): handheld.
        let mut arm = c.clone();
        arm.js.platform = Some("Linux armv8l".into());
        assert!(fonts_points(&arm, &s).is_empty());
        assert!(platform_fired(&arm, &s));
        // A worker's navigator says Linux under a UA switcher that rewrote the
        // page only: the override finding tells the lie, with or without a SYN.
        let page = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        let mut worker = c.clone();
        worker.contexts = Contexts {
            shared: None,
            reported: true,
            main: page.clone(),
            worker: Some(NavigatorView {
                platform: "Linux x86_64".into(),
                ..page.clone()
            }),
            non_native: Vec::new(),
        };
        assert!(fonts_points(&worker, &s).is_empty());
        let override_fired = |c: &ClientSignals| {
            score_client(c, &s)
                .1
                .iter()
                .any(|r| detection_signal(r).code == "consistency.navigator_override")
        };
        assert!(override_fired(&worker));
        // A worker that differs in another field keeps the fonts finding.
        worker.contexts.worker = Some(NavigatorView {
            timezone: "UTC".into(),
            ..page
        });
        assert!(override_fired(&worker));
        assert_eq!(fonts_points(&worker, &s), [15]);
        // The fonts are there, or nothing was measured.
        for fonts in [os_fonts("windows", true), os_fonts("", false)] {
            c.fonts = fonts;
            assert!(fonts_points(&c, &s).is_empty());
        }
    }

    #[test]
    fn accept_language_must_match_the_first_page_language() {
        let mut s = server("WINDOWS_OK", CHROME);
        let c = real_browser_client(); // en-US
        let found = |s: &ServerSignals| {
            score_client(&c, s)
                .1
                .iter()
                .any(|r| detection_signal(r).code == "consistency.accept_language")
        };
        assert!(!found(&s));
        s.accept_language = Some("de".into());
        assert!(found(&s));
        s.accept_language = None;
        assert!(!found(&s));
    }

    const HEADLESS_CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36";
    const FIREFOX_153_WINDOWS: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0";
    const CRIOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.7000.0 Mobile/15E148 Safari/604.1";

    /// The Accept-Language codes among these findings.
    fn accept_language_codes(found: &[(u32, Vec<String>)]) -> Vec<(u32, &'static str)> {
        found
            .iter()
            .flat_map(|(p, r)| r.iter().map(move |r| (*p, detection_signal(r).code)))
            .filter(|(_, code)| code.starts_with("consistency.accept_language"))
            .collect()
    }

    /// The headless shell's request: no Accept-Language at all.
    fn without_accept_language(ua: &str) -> ServerSignals {
        let mut s = server("WINDOWS_OK", ua);
        s.accept_language = None;
        s.accept_language_absent = true;
        s
    }

    #[test]
    fn a_missing_accept_language_scores_under_a_chromium_ua_only() {
        let mut c = real_browser_client();
        c.js.languages = vec!["en-US".into()];
        let s = without_accept_language(CHROME);
        assert_eq!(
            accept_language_codes(&client_findings(&c, &s)),
            [(12, "consistency.accept_language_missing")]
        );
        let v = merge(s, Some(&c), true);
        assert_eq!(codes_of(&v), ["consistency.accept_language_missing"]);
        assert_eq!(v.action, "clean", "{:?}", v.reasons);

        // The default headless UA is the brand rules' (`ua_expects_h3`);
        // Firefox's Settings can empty the list; Safari and CriOS are not
        // Chromium's network stack.
        for ua in [HEADLESS_CHROME, FIREFOX_153_WINDOWS, SAFARI_MAC, CRIOS] {
            let found = client_findings(&c, &without_accept_language(ua));
            assert!(accept_language_codes(&found).is_empty(), "{ua}: {found:?}");
        }
    }

    #[test]
    fn a_missing_accept_language_needs_a_page_language_and_no_header() {
        let finding = |header: Option<&str>, absent: bool, js: Option<&str>| {
            accept_language_finding(header, absent, Some(CHROME), js)
                .map(|(p, r)| (p, detection_signal(&r).code))
        };
        assert_eq!(
            finding(None, true, Some("en-US")),
            Some((12, "consistency.accept_language_missing"))
        );
        assert_eq!(finding(Some("en"), false, Some("en-US")), None);
        // A header the server could not read a language from (`x`, non-ASCII).
        assert_eq!(finding(None, false, Some("en-US")), None);
        // No page language: `browser.languages_empty` is its own rule.
        assert_eq!(finding(None, true, None), None);
        assert_eq!(finding(None, true, Some("")), None);
        // Never both: a header that disagrees is the mismatch alone.
        assert_eq!(
            finding(Some("de"), true, Some("en-US")),
            Some((12, "consistency.accept_language"))
        );

        let mut c = real_browser_client();
        c.js.languages.clear();
        c.js.language = None;
        let found = client_findings(&c, &without_accept_language(CHROME));
        assert!(accept_language_codes(&found).is_empty(), "{found:?}");
    }

    #[test]
    fn quoted_page_languages_keep_the_accept_language_code() {
        // The page's first language is client-sent text: a forged one must
        // not re-route the finding (to `none`, or to the anonymity axis).
        let s = server("WINDOWS_OK", CHROME); // header `en`
        for forged in ["udp egress", "no risk signals"] {
            let mut c = real_browser_client();
            c.js.languages = vec![forged.into()];
            let v = merge(s.clone(), Some(&c), true);
            let signal = v
                .signals
                .iter()
                .find(|s| s.code == "consistency.accept_language")
                .unwrap_or_else(|| panic!("{forged}: {:?}", v.reasons));
            assert_eq!(signal.axis, Axis::Automation);
            assert!(
                signal
                    .message
                    .ends_with("disagrees with the page's first language (?)"),
                "{}",
                signal.message
            );
            assert_eq!(v.anonymity, 0, "{forged}: {:?}", v.reasons);
            assert!(!v.anonymity_flags.contains(&"UDP leak"));
        }
        for raw in [
            "Accept-Language header (en) disagrees with the page's first language (udp egress)",
            "Accept-Language header (en) disagrees with the page's first language (decoy)",
        ] {
            assert_eq!(detection_signal(raw).code, "consistency.accept_language");
        }
        assert_eq!(
            detection_signal(
                "Accept-Language header missing while the page reports languages (udp egress)"
            )
            .code,
            "consistency.accept_language_missing"
        );
    }

    #[test]
    fn a_proxy_that_strips_accept_language_is_still_the_proxy() {
        // The intercepting-proxy visit (`intercepting_proxy_needs_a_rendering_
        // browser_and_an_agreeing_worker`): a TLS-inspecting middlebox may
        // also drop or rewrite the header.
        let mut s = server("LINUX_OK", CHROME); // OS mismatch, 70
        s.tls_grease = Some(false); // 20
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        let c = agreeing_windows_chrome();
        let stripped = ServerSignals {
            accept_language: None,
            accept_language_absent: true,
            ..s.clone()
        };
        let rewritten = ServerSignals {
            accept_language: Some("de".into()),
            ..s.clone()
        };
        for (s, quoted) in [
            (&stripped, "Accept-Language header missing"),
            (&rewritten, "Accept-Language header (de)"),
        ] {
            let v = merge(s.clone(), Some(&c), true);
            assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
            assert_eq!(v.score, 1, "{:?}", v.reasons);
            assert!(v.reasons[0].contains(quoted), "{}", v.reasons[0]);
            // The proxy's doing, not the headless shell's.
            assert!(!v.reasons[0].contains("headless"), "{}", v.reasons[0]);

            // Headless Linux Chrome under a CDP Windows override: the worker
            // says Linux, and the header finding stays beside the SYN.
            let mut spoof = c.clone();
            spoof.contexts.worker.as_mut().unwrap().platform = "Linux x86_64".into();
            let v = merge(s.clone(), Some(&spoof), true);
            let codes = codes_of(&v);
            assert!(!codes.contains(&"network.interception"), "{codes:?}");
            assert!(
                codes
                    .iter()
                    .any(|c| c.starts_with("consistency.accept_language")),
                "{codes:?}"
            );
        }

        // No transport mismatch, nothing to fold into: the finding stays.
        let v = merge(without_accept_language(CHROME), Some(&c), true);
        assert_eq!(codes_of(&v), ["consistency.accept_language_missing"]);

        // A filter that only added IP headers to the SYN never saw HTTP: the
        // missing header is the browser's and keeps its 12 beside the filter,
        // as without the filter, but never brings back the SYN's 40 (Chrome
        // with `--accept-lang=` behind a DPI tool).
        let mut filtered = without_accept_language(CHROME);
        filtered.syn_ip_anomaly = crate::p0f_fp::ip_layer_anomaly(&crate::p0f_fp::IpExt {
            v6_ext: crate::p0f_fp::V6_DEST,
            v4_opts: 0,
        });
        let alone = merge(without_accept_language(CHROME), Some(&c), true);
        for (s, code) in [
            (filtered.clone(), "consistency.accept_language_missing"),
            (
                ServerSignals {
                    accept_language: Some("de".into()),
                    accept_language_absent: false,
                    ..filtered.clone()
                },
                "consistency.accept_language",
            ),
        ] {
            let v = merge(s, Some(&c), true);
            assert_eq!(
                codes_of(&v),
                [code, "network.interception"],
                "{:?}",
                v.reasons
            );
            let filter = &v.reasons[1];
            assert!(filter.starts_with(PATH_FILTER), "{filter}");
            assert!(!filter.contains("Accept-Language"), "{filter}");
            assert_eq!(v.action, "clean", "{:?}", v.reasons);
            assert_eq!(v.score, alone.score, "{:?}", v.reasons);
        }
        filtered.accept_language = Some("en".into());
        filtered.accept_language_absent = false;
        let v = merge(filtered, Some(&c), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
    }

    #[test]
    fn lazy_loading_support_by_engine_version() {
        assert!(native_lazy_loading(Some(CHROME)));
        assert!(native_lazy_loading(Some(ANDROID_PHONE)));
        assert!(native_lazy_loading(Some(
            "Mozilla/5.0 (Android 14; Mobile; rv:131.0) Gecko/131.0 Firefox/131.0"
        )));
        assert!(!native_lazy_loading(Some(
            "Mozilla/5.0 (Windows NT 6.1) Gecko/20100101 Firefox/68.0"
        )));
        assert!(!native_lazy_loading(Some(
            "Mozilla/5.0 (Windows NT 10.0) Chrome/76.0.3809.100 Safari/537.36"
        )));
        assert!(!native_lazy_loading(Some("curl/8.0")));
        assert!(!native_lazy_loading(None));
    }

    #[test]
    fn scenario_real_chrome_is_clean() {
        let s = server("WINDOWS_OK", CHROME); // captured Windows stack, h3 seen, hp 5/5
        let v = merge(s, Some(&real_browser_client()), true);
        assert_eq!(
            v.action, "clean",
            "score {} reasons {:?}",
            v.score, v.reasons
        );
    }

    #[test]
    fn headless_hints_do_not_repeat_standalone_rules() {
        let s = server("WINDOWS_OK", CHROME);
        let mut c = ClientSignals::default();
        c.js.reported = true;
        c.js.hardware_concurrency = 8;
        c.js.webdriver = true;
        c.js.pdf_viewer_enabled = Some(false); // plugins 0: the standalone rule fires
        c.js.headless_hints = vec![
            "webdriver_flag".into(),
            "no_plugins".into(),
            "empty_languages".into(),
            "missing_chrome_obj".into(),
        ];
        let found = client_findings(&c, &s);
        let total: u32 = found.iter().map(|(p, _)| p).sum();
        let hints: Vec<&String> = found
            .iter()
            .flat_map(|(_, r)| r)
            .filter(|r| r.starts_with("Headless hints"))
            .collect();
        // webdriver 40 + no plugins 8 + empty languages 8 + one remaining hint 8.
        assert_eq!(hints, ["Headless hints: missing_chrome_obj"], "{found:?}");
        assert_eq!(total, 64, "{found:?}");
        // Without the standalone facts, the hints still count.
        c.js.webdriver = false;
        c.js.languages = vec!["en-US".into()];
        c.js.pdf_viewer_enabled = Some(true);
        let found = client_findings(&c, &s);
        assert!(found.iter().flat_map(|(_, r)| r).any(|r| r
            == "Headless hints: webdriver_flag, no_plugins, empty_languages, missing_chrome_obj"));
    }

    #[test]
    fn scenario_headless_chrome_is_blocked() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.h3_seen = false; // headless rarely upgrades to h3
        s.honeypot_loaded = 0; // never fetched the tracked images
        let mut c = ClientSignals::default();
        c.js.webdriver = true;
        c.js.automation_props = vec!["cdc_win_prop".into()];
        c.js.headless_hints = vec!["no_plugins".into(), "headless_ua".into()];
        c.screen = Screen {
            device_pixel_ratio: 0.0,
            ..Default::default()
        }; // 0×0 viewport
        let v = merge(s, Some(&c), true);
        assert_eq!(
            v.action, "block",
            "score {} reasons {:?}",
            v.score, v.reasons
        );
    }

    #[test]
    fn scenario_honest_curl_is_flagged_but_not_via_fingerprint() {
        // curl: non-browser UA, SYN not captured -> UNKNOWN. Must be flagged on
        // the UA layer, NOT mislabelled as a captured anomaly.
        let mut s = server("UNKNOWN", "curl/8.5.0");
        s.h3_seen = false;
        s.honeypot_loaded = 0;
        let v = merge(s, None, true);
        assert!(v.score >= 26, "score {}", v.score);
        assert!(v.reasons.iter().any(|r| r.contains("Non-browser")));
        // curl never claimed a browser, so no h3/honeypot penalties are stacked.
        assert!(!v.reasons.iter().any(|r| r.contains("HTTP/3")));
    }

    #[test]
    fn a_specific_tool_ja4_is_not_a_database_rule() {
        let mut s = server("UNIX_OK", "curl/8.5.0");
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s.tls_non_chromium_suites = true;
        s.geo_delta = 30; // push the single network modality into block range
        s.geo_reason = "test network anomaly".into();
        let v = merge(s, None, false);
        assert!(v.score >= 51);
        assert_eq!(
            v.action, "challenge",
            "a static JA4 value must not trigger decisiveness"
        );
    }

    #[test]
    fn scenario_curl_cffi_spoofed_ua_is_caught_by_stack_mismatch() {
        // curl_cffi/impersonate sends a Chrome-on-Windows UA but runs on a Linux
        // host, so the captured TCP/IP stack is UNIX_OK -> UA/OS mismatch.
        let mut s = server("UNIX_OK", CHROME);
        s.h3_seen = false;
        s.honeypot_loaded = 0;
        let v = merge(s, None, true);
        assert_eq!(
            v.action, "block",
            "score {} reasons {:?}",
            v.score, v.reasons
        );
        assert!(v.reasons.iter().any(|r| r.contains("spoofed UA")));
    }

    #[test]
    fn scenario_real_browser_with_missed_syn_is_not_a_false_positive() {
        // Fail-open: a genuine Chrome whose SYN the passive sniffer missed
        // (UNKNOWN label) is clean when every other signal is healthy.
        let s = server("UNKNOWN", CHROME); // h3 seen + hp 5/5 from the helper
        let v = merge(s, Some(&real_browser_client()), true);
        assert_eq!(
            v.action, "clean",
            "score {} reasons {:?}",
            v.score, v.reasons
        );
    }

    #[test]
    fn scenario_vpn_browser_is_clean_with_anonymity() {
        // A VPN-shaped SYN alone is also a mobile carrier's clamped MSS.
        let s = server("WINDOWS_VPN", CHROME);
        let v = merge(s.clone(), Some(&real_browser_client()), true);
        assert_eq!((v.action, v.anonymity), ("clean", 0), "{:?}", v.reasons);
        // Beside a hosting-network exit it is the VPN it looks like.
        let mut s = s;
        s.datacenter = true;
        let v = merge(s, Some(&real_browser_client()), true);
        assert_eq!(
            v.action, "clean",
            "score {} reasons {:?}",
            v.score, v.reasons
        );
        assert_eq!(
            (v.anonymity, v.anonymity_flags.as_slice()),
            (45, ["datacenter", "VPN"].as_slice())
        );
        assert_eq!(v.site_risk.usual, v.score);
        assert_eq!(v.site_risk.government, 51);
    }

    #[test]
    fn udp_egress_elsewhere_is_a_split_tunnel_leak() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.ip = "203.0.113.10".into();
        let leak = |s: &ServerSignals| merge(s.clone(), None, true);
        // Same address, or nothing observed: nothing to say.
        s.udp_egress = Some("203.0.113.10".into());
        assert_eq!(leak(&s).anonymity, 0);
        s.udp_egress = None;
        assert_eq!(leak(&s).anonymity, 0);
        // Another public network: the VPN carried only TCP.
        s.udp_egress = Some("198.18.0.1".into()); // not public (benchmark range)
        assert_eq!(leak(&s).anonymity, 0);
        s.udp_egress = Some("81.2.69.160".into());
        s.udp_egress_cc = Some("GB".into());
        let v = leak(&s);
        assert_eq!((v.score, v.anonymity), (1, 25), "{:?}", v.reasons);
        assert_eq!(v.signals[0].code, "network.udp_egress");
        assert!(v.reasons[0].contains("81.2.69.160, GB"), "{:?}", v.reasons);
        assert_eq!(v.anonymity_flags, ["UDP leak"]);
        // One carrier's NAT pool handing UDP another address is not a leak.
        s.udp_egress_same_network = true;
        assert_eq!(leak(&s).anonymity, 0);
        s.udp_egress_same_network = false;
        // Another family is dual-stack; one IPv6 /64 is one network.
        s.udp_egress = Some("2001:db8:1:2::5".into());
        assert_eq!(leak(&s).anonymity, 0);
        s.ip = "2a00:1450:4001:80b::1".into();
        s.udp_egress = Some("2a00:1450:4001:80b::2004".into());
        assert_eq!(leak(&s).anonymity, 0);
    }

    /// An IPv4 connection on `asn`/`org` whose page's WebRTC traffic left from
    /// `v6` on `v6_asn`/`v6_org` (ASN and geo lookups as `apply_udp_egress`
    /// fills them).
    fn dual_stack(
        ua: &str,
        (asn, org, dc): (u32, &str, bool),
        v6: &str,
        (v6_asn, v6_org, v6_dc, by_name): (u32, &str, bool, bool),
    ) -> ServerSignals {
        let mut s = server("WINDOWS_OK", ua);
        s.ip = "198.51.100.20".into();
        (s.asn, s.asn_org, s.datacenter) = (Some(asn), Some(org.into()), dc);
        s.udp_egress_v6 = Some(v6.into());
        s.udp_egress_v6_cc = Some("DE".into());
        s.udp_egress_v6_asn = Some(v6_asn);
        s.udp_egress_v6_org = Some(v6_org.into());
        s.udp_egress_v6_hosting = v6_dc;
        s.udp_egress_v6_by_name_only = by_name;
        s
    }

    const M247: (u32, &str, bool) = (9009, "M247 Europe SRL", true);
    const TELEKOM: (u32, &str, bool) = (3320, "Deutsche Telekom AG", false);
    const TELEKOM_V6: (u32, &str, bool, bool) = (3320, "Deutsche Telekom AG", false, false);
    const AMAZON_V6: (u32, &str, bool, bool) = (16509, "AMAZON-02", true, false);

    #[test]
    fn ipv6_leaving_from_home_beside_an_ipv4_vpn_exit_is_an_anonymity_finding() {
        // Rule (a): only IPv4 goes through the VPN.
        let s = dual_stack(CHROME, M247, "2003:e2:4f1a::5", TELEKOM_V6);
        let v = merge(s.clone(), None, true);
        let leak = v
            .signals
            .iter()
            .find(|x| x.code == "network.ipv6_leak")
            .unwrap_or_else(|| panic!("{:?}", v.reasons));
        assert_eq!(leak.axis, Axis::Anonymity);
        assert!(leak.message.starts_with("IPv6 traffic leaves from 2003:e2:4f1a::5 (Deutsche Telekom AG, DE), an access network"), "{}", leak.message);
        assert!(
            v.anonymity_flags.contains(&"IPv6 leak"),
            "{:?}",
            v.anonymity_flags
        );
        let without = merge(
            ServerSignals {
                udp_egress_v6: None,
                ..s.clone()
            },
            None,
            true,
        );
        assert_eq!((v.score, v.action), (without.score, without.action));
        // One tunnel: the group's strongest finding, beside the datacenter's.
        assert_eq!(
            (without.anonymity, v.anonymity),
            (25, 25),
            "{:?}",
            v.reasons
        );
        // Where the datacenter finding is weak (no h3 expected), it decides.
        let safari = ServerSignals {
            user_agent: Some(SAFARI_26.into()),
            expected_h3: false,
            ..s
        };
        let without = merge(
            ServerSignals {
                udp_egress_v6: None,
                ..safari.clone()
            },
            None,
            true,
        );
        assert_eq!(
            (without.anonymity, merge(safari, None, true).anonymity),
            (10, 25)
        );

        // Rule (b): a browser in a datacenter behind an IPv4-only proxy.
        let s = dual_stack(CHROME, TELEKOM, "2600:1f18:4a3:6900::7", AMAZON_V6);
        let v = merge(s.clone(), None, true);
        let without = merge(
            ServerSignals {
                udp_egress_v6: None,
                ..s
            },
            None,
            true,
        );
        assert_eq!(v.signals[0].code, "network.ipv6_leak", "{:?}", v.reasons);
        assert!(
            v.reasons[0].contains("(AMAZON-02, DE), a hosting network"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.anonymity, 25);
        assert_eq!((v.score, v.action), (without.score, without.action));
        // An unnamed AS is named by number.
        let mut s = dual_stack(CHROME, TELEKOM, "2600:1f18:4a3:6900::7", AMAZON_V6);
        (s.asn_org, s.udp_egress_v6_org, s.udp_egress_v6_cc) = (None, None, None);
        let v = merge(s, None, true);
        assert!(v.reasons[0].starts_with("IPv6 traffic leaves from 2600:1f18:4a3:6900::7 (AS16509), a hosting network, while the IPv4 connection 198.51.100.20 comes from an access network (AS3320)"), "{:?}", v.reasons);
    }

    #[test]
    fn ipv6_on_another_network_alone_is_not_a_leak() {
        let quiet = |s: ServerSignals| {
            let v = merge(s, None, true);
            assert!(
                v.signals.iter().all(|x| x.code != "network.ipv6_leak"),
                "{:?}",
                v.reasons
            );
        };
        let home = "2003:e2:4f1a::5";
        // Two access networks (a dual-stack carrier, a tunnel broker, two
        // WANs), two hosting networks, one network.
        quiet(dual_stack(
            CHROME,
            TELEKOM,
            home,
            (6939, "Hurricane Electric LLC", false, false),
        ));
        quiet(dual_stack(CHROME, M247, "2600:1f18::7", AMAZON_V6));
        quiet(dual_stack(CHROME, TELEKOM, home, TELEKOM_V6));
        quiet(dual_stack(
            CHROME,
            M247,
            "2a0d:5600::7",
            (9009, "M247 Europe SRL", false, false),
        ));
        // An ASN unknown on either side.
        let mut s = dual_stack(CHROME, M247, home, TELEKOM_V6);
        s.udp_egress_v6_asn = None;
        quiet(s);
        let mut s = dual_stack(CHROME, M247, home, TELEKOM_V6);
        s.asn = None;
        quiet(s);
        // Teredo and 6to4 ride on IPv4; ULA, link-local and loopback are no path.
        for v6 in [
            "2001:0::1",
            "2002:c633:6401::1",
            "fd00::1",
            "fe80::1",
            "::1",
            "2001:db8::1",
        ] {
            quiet(dual_stack(CHROME, M247, v6, TELEKOM_V6));
        }
        // An IPv6 connection is the split-tunnel check's.
        let mut s = dual_stack(CHROME, M247, home, TELEKOM_V6);
        s.ip = "2a0d:5600:24::5".into();
        quiet(s);
        // Access ISPs named like hosters, beside an access IPv4.
        for org in [
            "CloudiNet Provedor de Internet",
            "VPS Broadband And Telecommunications Pvt Ltd",
        ] {
            quiet(dual_stack(
                CHROME,
                TELEKOM,
                "2804:d41::5",
                (274669, org, true, true),
            ));
        }
    }

    #[test]
    fn the_ipv6_leak_code_is_anchored_and_does_not_confirm_a_clamped_mss() {
        for org in [
            "Intercepting Proxy UDP Egress",
            "Server Name (SNI) Ltd",
            "No Risk Signals Ltd",
        ] {
            let mut s = dual_stack(CHROME, TELEKOM, "2600:1f18::7", AMAZON_V6);
            s.udp_egress_v6_org = Some(org.into());
            s.asn_org = Some(org.into());
            let reason = ipv6_leak(&s.udp_view()).unwrap();
            let signal = detection_signal(&reason);
            assert_eq!(
                (signal.code, signal.axis),
                ("network.ipv6_leak", Axis::Anonymity),
                "{reason}"
            );
            let mut s = dual_stack(CHROME, M247, "2003:e2::5", TELEKOM_V6);
            s.udp_egress_v6_org = Some(org.into());
            s.asn_org = Some(org.into());
            assert_eq!(
                detection_signal(&ipv6_leak(&s.udp_view()).unwrap()).code,
                "network.ipv6_leak"
            );
        }
        assert_eq!(group_of("network.ipv6_leak"), Some(Group::Tunnel));
        assert!(!corroborates_reduced_mtu("network.ipv6_leak"));
        // A GTP-clamped carrier MSS beside rule (b) stays a carrier path.
        let vpn = server("WINDOWS_VPN", CHROME);
        let s = ServerSignals {
            p0f_label: vpn.p0f_label,
            base_score: vpn.base_score,
            base_reason: vpn.base_reason,
            final_label: vpn.final_label,
            ..dual_stack(CHROME, TELEKOM, "2600:1f18::7", AMAZON_V6)
        };
        let v = merge(s, None, true);
        let codes: Vec<_> = v.signals.iter().map(|x| x.code).collect();
        assert_eq!(codes, ["network.ipv6_leak"], "{:?}", v.reasons);
        assert_eq!(v.anonymity_flags, ["IPv6 leak"]);
    }

    #[test]
    fn webrtc_egress_slots_follow_the_connection_s_ip_version() {
        let hp = crate::honeypot::HpSummary {
            udp_egress_v4: Some("81.2.69.160".parse().unwrap()),
            udp_egress_v6: Some("2a00:1450:4001:80b::2004".parse().unwrap()),
            ..Default::default()
        };
        let mut s = server("WINDOWS_OK", CHROME);
        s.apply_honeypot(hp.clone());
        assert_eq!(s.udp_egress.as_deref(), Some("81.2.69.160"));
        assert_eq!(s.udp_egress_v6.as_deref(), Some("2a00:1450:4001:80b::2004"));
        s.ip = "2a0d:5600:24::5".into();
        s.apply_honeypot(hp);
        assert_eq!(s.udp_egress.as_deref(), Some("2a00:1450:4001:80b::2004"));
        assert_eq!(s.udp_egress_v6, None);
    }

    #[test]
    fn a_foreign_network_stack_is_one_finding_as_strong_as_its_strongest_part() {
        let curl_h2 = crate::stack_fp::H2Print {
            settings: vec![(3, 100), (4, 33_554_432)],
            window_update: Some(33_488_897),
            priority_frames: 0,
            pseudo: "m,p,s,a".into(),
        };
        let mut s = server("WINDOWS_OK", CHROME);
        s.tls_grease = Some(false); // 20
        s.h2 = Some(curl_h2.clone()); // 25
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into()); // 30, curl's cipher set
        s.tls_non_chromium_suites = true;
        let v = merge(s.clone(), None, true);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(
            v.reasons[0].starts_with("TLS ClientHello is not Chromium's"),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons[0].contains("HTTP/2 connection preface"),
            "{:?}",
            v.reasons
        );
        assert!(v.reasons[0].contains("no GREASE"), "{:?}", v.reasons);

        // Chrome's own stack: nothing.
        let mut chrome = server("WINDOWS_OK", CHROME);
        // Chrome 155 headless shell / Edge 156 / Brave, fresh; curl_cffi chrome identical.
        chrome.ja4 = Some("t13d1516h2_8daaf6152771_806a8c22fdea".into());
        chrome.h2 = Some(crate::stack_fp::H2Print {
            settings: vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)],
            window_update: Some(15_663_105),
            priority_frames: 0,
            pseudo: "m,a,s,p".into(),
        });
        assert_eq!(merge(chrome, None, true).score, 1);

        // A TLS-inspecting antivirus in front of a real, consistent browser.
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        let mut c = real_browser_client();
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        let v = merge(s, Some(&c), true);
        assert_eq!(v.score, 1, "{:?}", v.reasons);
        assert_eq!(v.signals[0].code, "network.interception");
    }

    const SAFARI_26: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";

    /// `server` for a Safari 26 on macOS whose hello is the captured 26.4 one.
    fn safari_server() -> ServerSignals {
        let mut s = server("DARWIN_OK", SAFARI_26);
        s.ja4 = Some("t13d2013h2_a09f3c656075_7f0f34a4126d".into());
        s
    }

    fn tls_codes(v: &MeVerdict) -> usize {
        v.signals
            .iter()
            .filter(|s| s.code == "protocol.tls_fingerprint")
            .count()
    }

    /// Safari 26 on a Mac whose page rendered and whose worker agreed.
    fn rendered_safari() -> ClientSignals {
        let mut c = real_browser_client();
        c.js.platform = Some("MacIntel".into());
        c.js.ua_data_platform = None;
        c.webgl.vendor = "Apple Inc.".into();
        c.webgl.renderer = "Apple GPU".into();
        let view = NavigatorView {
            ua: SAFARI_26.into(),
            platform: "MacIntel".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c
    }

    #[test]
    fn a_foreign_stack_under_a_safari_ua_is_one_transport_finding() {
        let mut baseline = safari_server();
        baseline.ja4 = None;
        let baseline = merge(baseline, None, true).score;
        let v = merge(safari_server(), None, true);
        assert_eq!(v.score, baseline, "{:?}", v.reasons);
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);

        // curl under a Safari UA: no GREASE (20) and another cipher set (30).
        let mut s = safari_server();
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s.tls_non_chromium_suites = true;
        s.tls_grease = Some(false);
        let v = merge(s.clone(), None, true);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(v.reasons[0].contains("not WebKit's"), "{:?}", v.reasons);
        assert!(v.reasons[0].contains("no GREASE"), "{:?}", v.reasons);
        assert_eq!(v.signals[0].code, "protocol.tls_fingerprint");

        // A real Safari behind a TLS-inspecting MDM or school filter.
        let v = merge(s, Some(&rendered_safari()), true);
        assert_eq!(v.signals[0].code, "network.interception", "{:?}", v.reasons);
        assert!(v.reasons[0].contains("not WebKit's"), "{:?}", v.reasons);
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);
    }

    #[test]
    fn safari_below_tls_1_3_is_the_version_finding_alone() {
        let mut s = safari_server();
        s.ja4 = Some("t12d2010h2_a09f3c656075_x".into());
        let v = merge(s, None, true);
        assert_eq!(v.score, 12, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(
            v.reasons[0].contains("max version < 1.3"),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn a_foreign_stack_is_not_judged_outside_the_captured_safaris() {
        let foreign = |ua: &str| {
            let mut s = server("DARWIN_OK", ua);
            s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
            s.tls_non_chromium_suites = true;
            s.tls_grease = Some(false);
            s
        };
        for ua in [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/28.0 Safari/605.1.15",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/140.0.3485.94 Mobile/15E148 Safari/605.1.15",
        ] {
            let v = merge(foreign(ua), None, true);
            assert_eq!(tls_codes(&v), 0, "{ua}: {:?}", v.reasons);
        }
        let mut fallback = foreign(SAFARI_26);
        fallback.ja4_exact = false;
        let v = merge(fallback, None, true);
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);
        let mut quic = foreign(SAFARI_26);
        quic.ja4 = Some("q13d0310h3_55b375c5d22e_x".into());
        let v = merge(quic, None, true);
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);
    }

    const FIREFOX_LINUX: &str =
        "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0";

    /// Firefox 158 on Linux whose hello is curl's: OpenSSL's cipher set, no
    /// GREASE (unjudged for Firefox), no record_size_limit.
    fn firefox_with_curls_hello() -> ServerSignals {
        let mut s = server("UNIX_OK", FIREFOX_LINUX);
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s.tls_non_chromium_suites = true;
        s.tls_grease = Some(false);
        s.tls_marks = Some(crate::tls_fp::MARK_CC_ZLIB | crate::tls_fp::MARK_CC_ZSTD);
        s
    }

    /// Firefox 158 on Linux whose page rendered and whose worker agreed. No
    /// client hints: Firefox sends none.
    fn rendered_firefox() -> ClientSignals {
        let mut c = real_browser_client();
        c.js.platform = Some("Linux x86_64".into());
        c.js.ua_data_platform = None;
        c.webgl.vendor = "Intel".into();
        c.webgl.renderer = "Intel(R) HD Graphics, or similar".into();
        let view = NavigatorView {
            ua: FIREFOX_LINUX.into(),
            platform: "Linux x86_64".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c
    }

    #[test]
    fn firefox_ua_with_a_script_hello_is_a_transport_finding() {
        let v = merge(firefox_with_curls_hello(), None, true);
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(
            v.reasons[0].starts_with("TLS ClientHello is not Firefox's"),
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons[0].contains("record_size_limit"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.signals[0].code, "protocol.tls_fingerprint");
        assert_eq!(v.signals[0].axis, Axis::Automation);

        // Fail-open: no exact hello of this connection, no marks.
        let mut s = firefox_with_curls_hello();
        s.tls_marks = None;
        let v = merge(s, None, true);
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);
        assert_eq!(v.score, 1, "{:?}", v.reasons);

        // Firefox's own hello.
        let mut s = firefox_with_curls_hello();
        let own = crate::stack_fp::captured::get("firefox158").parse();
        s.ja4 = Some(crate::tls_fp::ja4(&own).0);
        s.tls_marks = Some(own.marks());
        s.tls_non_chromium_suites = false;
        assert_eq!(merge(s, None, true).score, 1);
    }

    #[test]
    fn v21_reads_the_decoys_as_merge_does() {
        // `decoys_rendered`, v21's half of the collapse, against `merge`'s
        // own reading of the same decoys under a rendered Firefox.
        use crate::honeypot::HpSummary;
        let full = HpSummary {
            loaded: 5,
            total: 5,
            in_view: true,
            css_pointer: Some("fine"),
            ..Default::default()
        };
        for (hp, laid_out) in [
            (full.clone(), true),
            (
                HpSummary {
                    loaded: 0,
                    ..full.clone()
                },
                false,
            ),
            (
                HpSummary {
                    css_pointer: None,
                    ..full.clone()
                },
                false,
            ),
            (
                HpSummary {
                    in_view: false,
                    ..full.clone()
                },
                false,
            ),
            (
                HpSummary {
                    trap: true,
                    ..full.clone()
                },
                false,
            ),
            (
                HpSummary {
                    css_conflict: true,
                    ..full.clone()
                },
                false,
            ),
        ] {
            let mut s = firefox_with_curls_hello();
            s.apply_honeypot(hp.clone());
            let v = merge(s, Some(&rendered_firefox()), true);
            let collapsed = codes_of(&v).contains(&"network.interception");
            assert_eq!(collapsed, laid_out, "{hp:?}: {:?}", v.reasons);
            assert_eq!(
                decoys_rendered(&hp, Some(FIREFOX_LINUX)),
                laid_out,
                "{hp:?}"
            );
        }
    }

    #[test]
    fn firefox_behind_tls_inspection_is_interception_unless_something_else_fires() {
        let v = merge(firefox_with_curls_hello(), Some(&rendered_firefox()), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert!(v.reasons[0].contains("not Firefox's"), "{:?}", v.reasons);
        assert_eq!(v.score, 1, "{:?}", v.reasons);

        // Residual case: another automation finding of the client's own keeps
        // the stack finding on the automation axis.
        let mut c = rendered_firefox();
        c.interaction.reported = true;
        c.interaction.untrusted = 1;
        c.interaction.untrusted_types = vec!["click".into()];
        let v = merge(firefox_with_curls_hello(), Some(&c), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"automation.synthetic_input"), "{codes:?}");
        assert!(codes.contains(&"protocol.tls_fingerprint"), "{codes:?}");
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
        let tls = v
            .signals
            .iter()
            .find(|s| s.code == "protocol.tls_fingerprint")
            .unwrap();
        assert_eq!(tls.axis, Axis::Automation);
    }

    #[test]
    fn a_chromium_stack_under_a_firefox_ua_is_one_joined_finding() {
        let mut s = server("UNIX_OK", FIREFOX_LINUX);
        // The default hello is Chrome 155's: ALPS (0x44cd).
        assert!(crate::tls_fp::has_alps(s.tls_marks.unwrap()));
        s.h2 = Some(crate::stack_fp::H2Print {
            settings: vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)],
            window_update: Some(15_663_105),
            priority_frames: 0,
            pseudo: "m,a,s,p".into(),
        });
        let v = merge(s, None, true);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(
            v.reasons[0].starts_with("TLS ClientHello is not Firefox's"),
            "{:?}",
            v.reasons
        );
        assert!(v.reasons[0].contains("ALPS"), "{:?}", v.reasons);
        assert!(
            v.reasons[0].contains("HTTP/2 connection preface"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.signals[0].code, "protocol.h2_fingerprint");
        assert_eq!(v.score, 30, "{:?}", v.reasons);
    }

    /// `server` for `ua` whose exact TCP hello is the captured `hello` with
    /// `suites` put in front of its cipher list, with every field the sniffer
    /// derives from a hello filled.
    fn with_hello(label: &str, ua: &str, hello: &str, suites: &[u16]) -> ServerSignals {
        let bytes = crate::tls_fp::with_ciphers_prepended(
            &crate::stack_fp::captured::get(hello).bytes(),
            suites,
        );
        let ch = crate::tls_fp::parse_client_hello(&bytes).unwrap();
        let mut s = server(label, ua);
        s.ja4 = Some(crate::tls_fp::ja4(&ch).0);
        s.tls_grease = Some(ch.has_grease);
        s.tls_alpn = ch.alpns.clone();
        s.tls_semantic_issues = ch.semantic_issues;
        s.tls_client_hello_bytes = Some(ch.hello_len as u16);
        s.tls_marks = Some(ch.marks());
        s.tls_legacy_suites = crate::tls_fp::legacy_classes(&ch.ciphers);
        s.tls_non_chromium_suites = crate::stack_fp::non_chromium_suites(ch.ciphers.clone());
        s
    }

    const LEGACY_REASON: &str = "TLS ClientHello offers cipher suites no current browser sends";

    /// `rendered_safari` with `ua` in the page and the worker.
    fn rendered_webkit(ua: &str) -> ClientSignals {
        let mut c = rendered_safari();
        c.contexts.main.ua = ua.into();
        c.contexts.worker.as_mut().unwrap().ua = ua.into();
        c
    }

    #[test]
    fn legacy_suites_under_firefox_are_a_transport_finding() {
        let own = merge(
            with_hello("UNIX_OK", FIREFOX_LINUX, "firefox158", &[]),
            None,
            true,
        );
        assert_eq!((own.score, tls_codes(&own)), (1, 0), "{:?}", own.reasons);

        let s = with_hello("UNIX_OK", FIREFOX_LINUX, "firefox158", &[0x0005]);
        assert_eq!(s.tls_legacy_suites, crate::tls_fp::LEGACY_RC4);
        // NSS's marks are intact: the cipher list alone gives it away.
        let v = merge(s.clone(), None, true);
        assert_eq!((v.score, v.action), (25, "clean"), "{:?}", v.reasons);
        assert_eq!(
            codes_of(&v),
            ["protocol.tls_fingerprint"],
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons[0].starts_with(&format!("{LEGACY_REASON} (RC4)")),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.signals[0].axis, Axis::Automation);

        // A real Firefox behind a TLS-inspecting box that offers RC4.
        let v = merge(s.clone(), Some(&rendered_firefox()), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert!(v.reasons[0].contains(LEGACY_REASON), "{:?}", v.reasons);
        assert_eq!(v.score, 1, "{:?}", v.reasons);

        // Exact-only: a per-IP fallback hello is not this connection's.
        let mut fallback = s.clone();
        fallback.ja4_exact = false;
        assert_eq!(tls_codes(&merge(fallback, None, true)), 0);

        // With another HTTP/2 preface: one stack finding at the higher part,
        // named by the preface as every joined stack finding is.
        let mut h2 = s;
        h2.h2 = Some(crate::stack_fp::H2Print {
            settings: vec![(1, 65_536), (4, 131_072), (5, 16_384)],
            window_update: Some(12_517_377),
            priority_frames: 0,
            pseudo: "m,p,s,a".into(),
        });
        let v = merge(h2, None, true);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(v.reasons[0].starts_with(LEGACY_REASON), "{:?}", v.reasons);
        assert!(
            v.reasons[0].contains("HTTP/2 connection preface is not Firefox's"),
            "{:?}",
            v.reasons
        );
        assert_eq!(codes_of(&v), ["protocol.h2_fingerprint"]);
        assert_eq!(v.score, 25, "{:?}", v.reasons);
    }

    #[test]
    fn legacy_suites_under_apple_webkit_count_once_in_the_stack() {
        const SAFARI_16: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15";
        // Safari 16 on a Mac is outside the captured range `ja4_mismatch`
        // judges: the legacy suites are the whole finding.
        let s = with_hello("DARWIN_OK", SAFARI_16, "safari264_macos", &[0x0005]);
        let v = merge(s, None, true);
        assert_eq!((v.score, v.action), (25, "clean"), "{:?}", v.reasons);
        assert_eq!(
            codes_of(&v),
            ["protocol.tls_fingerprint"],
            "{:?}",
            v.reasons
        );

        // Behind a Linux box: the OS mismatch adds on top, but a net-only
        // visit cannot block.
        let s = with_hello("UNIX_OK", SAFARI_16, "safari264_macos", &[0x0005]);
        let alone = merge(
            with_hello("UNIX_OK", SAFARI_16, "safari264_macos", &[]),
            None,
            true,
        );
        let v = merge(s.clone(), None, true);
        assert_eq!(v.score, (alone.score + 25).min(100), "{:?}", v.reasons);
        assert!(v.score > 75, "{:?}", v.reasons);
        assert_eq!(v.action, "challenge", "{:?}", v.reasons);
        // The page rendered and the worker agreed: the middlebox in front.
        let v = merge(s, Some(&rendered_webkit(SAFARI_16)), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert!(v.reasons[0].contains(LEGACY_REASON), "{:?}", v.reasons);

        // A judged Safari: the extra suite changes WebKit's cipher hash too.
        // One finding, the higher part's 30, not 55.
        let v = merge(
            with_hello("DARWIN_OK", SAFARI_26, "safari264_macos", &[0x0005]),
            None,
            true,
        );
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(v.reasons[0].contains("not WebKit's"), "{:?}", v.reasons);
        assert!(v.reasons[0].contains(LEGACY_REASON), "{:?}", v.reasons);

        // Safari's own 3DES suites are not legacy, and Safari 15 is not judged.
        let own = with_hello("DARWIN_OK", SAFARI_16, "safari264_macos", &[0x000a]);
        assert_eq!(own.tls_legacy_suites, 0);
        assert_eq!(tls_codes(&merge(own, None, true)), 0);
        let safari_15 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.2 Safari/605.1.15";
        let v = merge(
            with_hello("DARWIN_OK", safari_15, "safari264_macos", &[0x0005]),
            None,
            true,
        );
        assert_eq!(tls_codes(&v), 0, "{:?}", v.reasons);
    }

    #[test]
    fn legacy_suites_under_a_chromium_ua_are_ja4_mismatch_alone() {
        let v = merge(
            with_hello("WINDOWS_OK", CHROME, "chrome155", &[0x0005]),
            None,
            true,
        );
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        assert_eq!(v.reasons.len(), 1, "{:?}", v.reasons);
        assert!(v.reasons[0].contains("not Chromium's"), "{:?}", v.reasons);
        assert!(!v.reasons[0].contains(LEGACY_REASON), "{:?}", v.reasons);
        // An Android WebView whose model names a bot has no `expected_h3`:
        // neither rule judges it.
        let cubot = "Mozilla/5.0 (Linux; Android 13; CUBOT KINGKONG 9; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/138.0.7204.179 Mobile Safari/537.36";
        let s = with_hello("UNIX_OK", cubot, "chrome155", &[0x0005]);
        assert!(!s.expected_h3 && s.tls_legacy_suites != 0);
        assert_eq!(tls_codes(&merge(s, None, true)), 0);
    }

    #[test]
    fn on_device_interception_does_not_confirm_an_mss_vpn_label() {
        // A Mac with a TLS-scanning antivirus or AdGuard, on an iPhone hotspot
        // or 5G fixed wireless that clamps the MSS: the SYN is the Mac's own,
        // so the interceptor runs on the device and the clamp is the carrier's.
        let mut s = server("DARWIN_VPN", SAFARI_26);
        s.mss = Some(1380);
        s.mtu = Some(1420);
        s.mtu_reduced = true;
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s.tls_non_chromium_suites = true;
        s.tls_grease = Some(false);
        let v = merge(s, Some(&rendered_safari()), true);
        assert_eq!(
            v.signals.iter().map(|s| s.code).collect::<Vec<_>>(),
            ["network.interception"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.anonymity), (1, 10), "{:?}", v.reasons);
        assert_eq!(v.anonymity_flags, ["TLS interception"]);

        // A proxy on another OS brings its own SYN, and that interception
        // still confirms the clamp.
        let mut s = server("LINUX_OK", CHROME);
        s.mss = Some(1380);
        s.mtu = Some(1420);
        s.mtu_reduced = true;
        s.tls_grease = Some(false);
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        let v = merge(s, Some(&c), true);
        let codes: Vec<_> = v.signals.iter().map(|s| s.code).collect();
        assert!(codes.contains(&"network.interception"), "{codes:?}");
        assert!(codes.contains(&"network.mtu"), "{codes:?}");
    }

    #[test]
    fn one_tunnel_seen_six_ways_counts_once() {
        let mut s = server("WINDOWS_VPN", CHROME); // 45
        s.datacenter = true; // 25
        s.hops = Some(2); // 12
        s.dns_resolver_hosting = true; // 8
        s.proxy_headers = vec!["via".into()]; // 6
        s.mtu_reduced = true; // suppressed under a VPN label
        let v = merge(s, None, true);
        assert_eq!(v.anonymity, 45, "tunnel group: strongest finding, cap 45");
        assert_eq!(v.score, 1);
        for flag in ["VPN", "datacenter", "nearby exit", "DNS leak", "proxy"] {
            assert!(v.anonymity_flags.contains(&flag), "{:?}", v.anonymity_flags);
        }
    }

    #[test]
    fn intercepting_proxy_needs_a_rendering_browser_and_an_agreeing_worker() {
        // A real Windows Chrome behind a Linux TLS-inspecting proxy: the stack is
        // Linux and has no GREASE, yet the page rendered and nothing else disagrees.
        let mut s = server("LINUX_OK", CHROME); // OS mismatch, 70
        s.tls_grease = Some(false); // 20
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view.clone()),
            non_native: Vec::new(),
        };
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(v.score, 1, "{:?}", v.reasons);
        assert_eq!(
            v.signals.iter().map(|s| s.code).collect::<Vec<_>>(),
            ["network.interception"]
        );
        assert!(v.anonymity_flags.contains(&"TLS interception"));

        // An Intel Chrome under Rosetta behind the same proxy: as real.
        let mut mac = s.clone();
        mac.user_agent = Some(CHROME_MAC.into());
        let mut rosetta = c.clone();
        rosetta.js.platform = Some("MacIntel".into());
        rosetta.js.ua_data_platform = Some("macOS".into());
        let mac_view = NavigatorView {
            ua: CHROME_MAC.into(),
            platform: "MacIntel".into(),
            nan_byte: 255,
            ..view.clone()
        };
        rosetta.contexts.main = mac_view.clone();
        rosetta.contexts.worker = Some(mac_view);
        rosetta.webgl.renderer =
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)".into();
        let codes = codes_of(&merge(mac, Some(&rosetta), true));
        assert!(codes.contains(&"network.interception"), "{codes:?}");
        assert!(codes.contains(&"consistency.device_reference"), "{codes:?}");

        // Headless Linux Chrome under a CDP Windows override: the worker says Linux.
        let mut spoof = c.clone();
        spoof.contexts.worker = Some(NavigatorView {
            platform: "Linux x86_64".into(),
            ..view
        });
        let v = merge(s.clone(), Some(&spoof), true);
        assert!(v.score >= 76, "{:?}", v.reasons);
        assert!(
            v.signals
                .iter()
                .any(|s| s.code == "consistency.os_user_agent")
        );

        // A real Windows browser behind the proxy has its OS's fonts, or its
        // probe measured nothing: still the proxy.
        for fonts in [os_fonts("windows", true), os_fonts("", false)] {
            let mut real = c.clone();
            real.fonts = fonts;
            let v = merge(s.clone(), Some(&real), true);
            assert_eq!(v.score, 1, "{:?}", v.reasons);
            assert_eq!(codes_of(&v), ["network.interception"]);
        }
        // A Linux host under the Windows UA, page and worker agreeing: the
        // fonts cancel the collapse, as a disagreeing worker does. The SYN
        // and the fonts tell one lie and add the stronger one's points.
        let mut linux_host = c.clone();
        linux_host.fonts = os_fonts("windows", false);
        let v = merge(s.clone(), Some(&linux_host), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        assert!(codes.contains(&"consistency.os_fonts"), "{codes:?}");
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
        assert_eq!((v.score, v.action), (90, "block"), "{:?}", v.reasons);
        // The SYN and the fonts alone (a lazy spoof) stay a challenge.
        let mut grease = s.clone();
        grease.tls_grease = Some(true);
        let v = merge(grease, Some(&linux_host), true);
        assert_eq!((v.score, v.action), (70, "challenge"), "{:?}", v.reasons);

        // No worker answer: no proof, the mismatch stays an automation finding.
        let mut silent = c.clone();
        silent.contexts.worker = None;
        let v = merge(s.clone(), Some(&silent), true);
        assert!(
            v.signals
                .iter()
                .any(|s| s.code == "consistency.os_user_agent")
        );

        // A page that says it was hidden owes only its eager images, and all
        // of them came: but no lazy-in-view decoy was asked for, so nothing
        // shows that a CSS engine laid the page out.
        let mut hidden = c;
        hidden.assets.page_hidden = true;
        let mut eager_only = s;
        eager_only.honeypot_in_view = false;
        eager_only.honeypot_loaded = 2;
        eager_only.honeypot_total = 2;
        let v = merge(eager_only, Some(&hidden), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
    }

    /// Brand lists as the probe sends them: (name, major).
    fn brand_list(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|&(name, major)| (name.into(), major.into()))
            .collect()
    }

    /// A Windows Chrome 143 whose page rendered and whose worker agreed, with
    /// the client hints `uach` in JavaScript.
    fn windows_chrome_client(uach: &str) -> ClientSignals {
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c.uach = uach.into();
        c.uach_brands = brand_list(&[("Chromium", "143"), ("Not(A:Brand", "24")]);
        c.uach_full = c.uach_brands.clone();
        c
    }

    #[test]
    fn javascript_client_hints_count_once_beside_the_other_rules() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.ch_chromium_major = Some(143);
        let found = |s: &ServerSignals, c: &ClientSignals| -> Vec<&'static str> {
            client_findings(c, s)
                .iter()
                .flat_map(|(_, reasons)| reasons)
                .map(|r| detection_signal(r).code)
                .collect()
        };
        let playwright = windows_chrome_client("x86:64:10.0:");
        assert_eq!(found(&s, &playwright), ["consistency.client_hints_js"]);
        assert!(found(&s, &windows_chrome_client("x86:64:19.0.0:")).is_empty());
        // The header hints already contradict the UA (scored with the
        // server's findings).
        let mut header = s.clone();
        header.client_hints = Some((
            20,
            "Client hints report Chromium 142 but the User-Agent says Chrome 143".into(),
        ));
        assert!(found(&header, &playwright).is_empty());
        // A misshapen GREASE brand contradicts nothing: both count.
        header.client_hints = Some((15, GREASE_BRAND_REASON.into()));
        assert_eq!(found(&header, &playwright), ["consistency.client_hints_js"]);
        let mut platform = s.clone();
        platform.ua_ch_platform_mismatch = true;
        assert!(found(&platform, &playwright).is_empty());
        // A page script replaced the getters: the override is scored once.
        let mut replaced = playwright.clone();
        replaced.contexts.non_native = vec!["userAgent".into(), "userAgentData".into()];
        assert_eq!(found(&s, &replaced), ["consistency.navigator_override"]);
        // navigator.userAgent is not the header's.
        let mut other_ua = playwright.clone();
        other_ua.ua = Some(CHROME.replace("Chrome/143", "Chrome/142"));
        assert_eq!(found(&s, &other_ua), ["consistency.user_agent"]);
        // The same UA, as the probe sends it, does not count as another.
        let mut same_ua = playwright;
        same_ua.ua = Some(format!(" {CHROME}"));
        assert_eq!(found(&s, &same_ua), ["consistency.client_hints_js"]);
    }

    #[test]
    fn javascript_client_hints_of_a_real_browser_keep_the_interception_collapse() {
        // A real Windows Chrome behind a Linux TLS-inspecting proxy that also
        // brings its own cipher set.
        let mut s = server("LINUX_OK", CHROME); // OS mismatch, 70
        s.tls_grease = Some(false); // 20
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into()); // 30, curl's cipher set
        s.tls_non_chromium_suites = true;
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        s.ch_chromium_major = Some(143);
        for uach in [
            "x86:64:19.0.0:",
            "x86:64:10.0.0:",
            "x86:64:0.1.0:",
            "x86:64::",
            "",
        ] {
            let v = merge(s.clone(), Some(&windows_chrome_client(uach)), true);
            assert_eq!(codes_of(&v), ["network.interception"], "{uach}");
            assert_eq!(v.action, "clean", "{uach}");
        }
        // A User-Agent override's platformVersion is a client finding: the
        // page no longer says nothing contradictory about itself. It keeps
        // the header's OS, so the SYN stays the relay's.
        let v = merge(s, Some(&windows_chrome_client("x86:64:10.0:")), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "consistency.client_hints_js",
                "network.tcp_relay",
                "protocol.tls_fingerprint"
            ],
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn javascript_client_hints_behind_a_relay_keep_their_own_points() {
        // A Windows Chrome behind a forward proxy: the DevTools "Chrome —
        // Windows" preset keeps the OS, and a fork's brand missing from
        // fullVersionList is no OS claim either. Neither is the header-OS
        // lie, so the SYN stays the relay's and the hit scores alone.
        let mut s = server("UNIX_OK", CHROME);
        s.ch_chromium_major = Some(143);
        let devtools = windows_chrome_client("x86:64:10.0:");
        let mut fork = windows_chrome_client("x86:64:19.0.0:");
        fork.uach_brands.push(("Island".into(), "143".into()));
        for (c, points) in [(devtools, 20), (fork, 15)] {
            let v = merge(s.clone(), Some(&c), true);
            assert_eq!(
                sorted_codes(&v),
                ["consistency.client_hints_js", "network.tcp_relay"],
                "{:?}",
                v.reasons
            );
            assert_eq!((v.score, v.action), (points, "clean"));
        }
    }

    #[test]
    fn a_misshapen_grease_brand_behind_a_relay_keeps_its_own_points() {
        // A Windows Chrome whose extension wrote sec-ch-ua by hand, keeping
        // the OS, behind a forward proxy: a defect of the header, not the
        // header-OS lie, so the SYN stays the relay's.
        let mut s = server("UNIX_OK", CHROME);
        s.client_hints = Some((15, GREASE_BRAND_REASON.into()));
        let v = merge(s, Some(&agreeing_windows_chrome()), true);
        assert_eq!(
            sorted_codes(&v),
            ["consistency.client_hints", "network.tcp_relay"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (15, "clean"));
        // Behind a TLS-inspecting proxy: the proxy's TLS stays beside it, as
        // beside the page's own hints.
        let mut s = server("LINUX_OK", CHROME);
        s.tls_grease = Some(false);
        s.ja4 = Some("t13d3013h2_1d37bd780c83_8537cf56674e".into());
        s.tls_non_chromium_suites = true;
        s.client_hints = Some((15, GREASE_BRAND_REASON.into()));
        let v = merge(s, Some(&agreeing_windows_chrome()), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "consistency.client_hints",
                "network.tcp_relay",
                "protocol.tls_fingerprint"
            ],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (45, "observe"));
    }

    #[test]
    fn key_share_violation_is_the_proxys_stack() {
        // The proxy above, now with GREASE but misordered key shares: a stack
        // part, so it collapses with the SYN rather than staying a semantic
        // issue that blocks the collapse.
        let mut s = server("LINUX_OK", CHROME);
        s.tls_semantic_issues = crate::tls_fp::ISSUE_KEY_SHARE_ORDER;
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(v.score, 1, "{:?}", v.reasons);
        assert_eq!(codes_of(&v), ["network.interception"]);
        assert!(v.anonymity_flags.contains(&"TLS interception"));
        assert!(
            v.reasons[0].contains("key shares out of"),
            "{:?}",
            v.reasons
        );

        let mut silent = c;
        silent.contexts.worker = None;
        let codes = codes_of(&merge(s, Some(&silent), true));
        assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        assert!(codes.contains(&"protocol.tls_fingerprint"), "{codes:?}");
    }

    #[test]
    fn a_weak_second_modality_does_not_turn_a_challenge_into_a_block() {
        // The intercepting-proxy visit above, with one lazy image still in
        // flight when /me left (the probe gives lazy images 1.2 s after the
        // eager ones).
        let mut s = server("LINUX_OK", CHROME); // OS mismatch, 70
        s.tls_grease = Some(false); // 20
        s.honeypot_loaded = 2;
        s.honeypot_total = 3;
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        // The CSS beacon and the agreeing worker still show a rendering
        // browser: the stack collapses into interception, the late image stays.
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(
            codes_of(&v),
            ["network.interception", "behavior.asset_honeypot"]
        );
        assert_eq!((v.score, v.action), (6, "clean"), "{:?}", v.reasons);
        // A proxy that also stripped Origin: the collapse stands, and the
        // missing Origin adds its own 10.
        let mut stripped = s.clone();
        stripped.fetch_metadata_conflict = Some(POST_WITHOUT_ORIGIN_REASON);
        let v = merge(stripped.clone(), Some(&c), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "behavior.asset_honeypot",
                "network.interception",
                "protocol.fetch_metadata"
            ],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (16, "clean"), "{:?}", v.reasons);
        // Sec-Fetch-User off a navigation is no proxy's: the browser is not
        // what it claims, and the stack mismatch stays automation.
        stripped.fetch_metadata_conflict = Some(FETCH_USER_OFF_NAVIGATION_REASON);
        let v = merge(stripped, Some(&c), true);
        assert!(
            !codes_of(&v).contains(&"network.interception"),
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (100, "challenge"), "{:?}", v.reasons);

        // No worker answer: the mismatch stays automation (96), undecided.
        let mut silent = c.clone();
        silent.contexts.worker = None;
        let v = merge(s.clone(), Some(&silent), true);
        assert_eq!((v.score, v.action), (96, "challenge"), "{:?}", v.reasons);
        // A spoof the server decides on its own (a browser UA without
        // Fetch-Metadata, 10): the mismatch is a block modality, but 6 points
        // of late image are no second source.
        s.fetch_metadata_missing = true;
        let v = merge(s.clone(), Some(&silent), true);
        assert_eq!((v.score, v.action), (100, "challenge"), "{:?}", v.reasons);

        // Two weak findings of one modality add up to real corroboration.
        let mut weak = silent.clone();
        weak.js.plugins = 0;
        weak.js.pdf_viewer_enabled = Some(false); // 8
        weak.js.hardware_concurrency = 0; // 8
        s.honeypot_loaded = 3;
        let v = merge(s.clone(), Some(&weak), true);
        assert_eq!(v.action, "block", "{:?}", v.reasons);

        // No image at all (15 points): a scraper or images turned off, still
        // a block, and no rendering engine to collapse the stack into.
        s.honeypot_loaded = 0;
        for client in [&c, &silent] {
            let v = merge(s.clone(), Some(client), true);
            assert_eq!(v.action, "block", "{:?}", v.reasons);
            assert!(
                !codes_of(&v).contains(&"network.interception"),
                "{:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn zero_images_reason_keeps_its_code() {
        let mut s = server("WINDOWS_OK", CHROME);
        s.honeypot_loaded = 0;
        let v = merge(s, None, true);
        assert_eq!(codes_of(&v), ["behavior.asset_honeypot"], "{:?}", v.reasons);
        assert_eq!(v.score, 15);
        assert!(v.reasons[0].contains("a browser with images turned off"));
    }

    /// A client whose page and worker agree on `platform`, with this WebGL GPU.
    fn consistent_client(
        platform: &str,
        ch_platform: &str,
        ua: &str,
        webgl: WebGl,
    ) -> ClientSignals {
        let mut c = real_browser_client();
        c.js.platform = Some(platform.into());
        c.js.ua_data_platform = Some(ch_platform.into());
        let view = NavigatorView {
            ua: ua.into(),
            platform: platform.into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c.webgl = webgl;
        c
    }

    fn rendered(label: &str, ua: &str) -> ServerSignals {
        let mut s = server(label, ua);
        s.honeypot_loaded = 5;
        s.honeypot_total = 5;
        s
    }

    #[test]
    fn mac_hosted_windows_profile_is_not_an_intercepting_proxy() {
        // An anti-detect kit on a Mac presenting Windows: macOS SYN, the worker
        // renamed too, WebGL renamed to an NVIDIA Direct3D GPU with its limits.
        let s = rendered("DARWIN_OK", CHROME);
        let mut c = consistent_client(
            "Win32",
            "Windows",
            CHROME,
            gl("Google Inc. (NVIDIA)", D3D11_RTX, HARDWARE_LIMITS),
        );
        // Alone, the OS mismatch reads as a relay in front of a real browser.
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        assert_eq!(v.score, 1);
        // Its WebGPU adapter is the Mac's own GPU.
        c.webgpu = adapter("apple", false);
        let v = merge(s, Some(&c), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"consistency.gpu_api"), "{codes:?}");
        assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        assert_eq!((v.action, v.anonymity), ("block", 0), "{:?}", v.reasons);
    }

    #[test]
    fn windows_hosted_mac_profile_is_not_an_intercepting_proxy() {
        let s = rendered("WINDOWS_OK", CHROME_MAC);
        let mut c = consistent_client(
            "MacIntel",
            "macOS",
            CHROME_MAC,
            gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS),
        );
        c.webgpu = adapter("nvidia", false);
        let v = merge(s, Some(&c), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"consistency.gpu_api"), "{codes:?}");
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
        assert_eq!(v.action, "block", "{:?}", v.reasons);
    }

    #[test]
    fn gpu_api_check_fails_open() {
        let s = rendered("DARWIN_OK", CHROME);
        let base = consistent_client(
            "Win32",
            "Windows",
            CHROME,
            gl("Google Inc. (NVIDIA)", D3D11_RTX, HARDWARE_LIMITS),
        );
        let without = merge(s.clone(), Some(&base), true);
        let unreported = WebGpu {
            reported: false,
            ..adapter("apple", false)
        };
        let no_adapter = WebGpu {
            adapter: false,
            ..adapter("apple", false)
        };
        for gpu in [
            unreported,
            no_adapter,
            adapter("", false),
            adapter("google", true),
            adapter("apple", true),
        ] {
            let mut c = base.clone();
            c.webgpu = gpu.clone();
            let v = merge(s.clone(), Some(&c), true);
            assert_eq!(
                (v.score, codes_of(&v)),
                (without.score, codes_of(&without)),
                "{gpu:?}"
            );
        }
    }

    #[test]
    fn platform_tokens_inside_other_tokens() {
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
                "Mozilla/5.0 (Mobile; LYF/F300B/LYF-F300B-001-01-15-130718-i;Android; rv:48.0) Gecko/48.0 Firefox/48.0 KAIOS/2.5",
                "linux",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/155.0.7727.47 Mobile/15E148 Safari/604.1",
                "ios",
            ),
            // iPadOS asks for the desktop site by default.
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
                "mac",
            ),
            // Android Chrome's "desktop site".
            (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
                "linux",
            ),
        ] {
            assert_eq!(platform_family(value), family, "{value}");
        }
    }

    /// A macOS app's web view with CFNetwork's Darwin token.
    const MAC_WEBVIEW: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) MyApp/3.1 Darwin/23.2.0";
    /// An Electron app on a Mac whose name holds "win".
    const MAC_ELECTRON: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Twine/2.6.2 Chrome/120.0.6099.291 Electron/28.2.1 Safari/537.36";

    #[test]
    fn platform_family_matches_windows_by_token() {
        for (value, family) in [
            ("Win32", "win"),
            ("Win64", "win"),
            ("Windows", "win"),
            (CHROME, "win"),
            // CFNetwork apps send the same token on macOS and iOS.
            ("CFNetwork/1490 Darwin/23.2.0", "mac"),
            (MAC_WEBVIEW, "mac"),
            (MAC_ELECTRON, "mac"),
            ("Twine", "other"),
            ("MacIntel", "mac"),
            ("Linux x86_64", "linux"),
            ("iPhone", "ios"),
            (ANDROID_PHONE, "android"),
        ] {
            assert_eq!(platform_family(value), family, "{value}");
            assert_eq!(crate::fp_v21::plat_family(value), family, "{value}");
        }
    }

    #[test]
    fn a_mac_app_ua_without_a_windows_token_is_no_platform_conflict() {
        for ua in [MAC_WEBVIEW, MAC_ELECTRON] {
            let mut c = real_browser_client();
            c.js.platform = Some("MacIntel".into());
            c.js.ua_data_platform = Some("macOS".into());
            c.webgl = gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS);
            let codes: Vec<_> = client_findings(&c, &server("DARWIN_OK", ua))
                .into_iter()
                .flat_map(|(_, r)| r)
                .map(|r| detection_signal(&r).code)
                .collect();
            assert!(!codes.contains(&"consistency.platform"), "{ua}: {codes:?}");
        }
    }

    /// Chrome on a Chromebook: navigator.platform is uname's "Linux <arch>",
    /// the UA says CrOS and UA-CH "Chrome OS" ("Chromium OS" unbranded).
    /// Android desktop builds that pose as ChromeOS report "Linux aarch64".
    #[test]
    fn a_chromebook_is_no_platform_spoof() {
        const CROS: &str = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        const LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let intel = || {
            gl(
                "Google Inc. (Intel)",
                "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL ES 3.2)",
                HARDWARE_LIMITS,
            )
        };
        let linux = merge(
            rendered("UNIX_OK", LINUX),
            Some(&consistent_client("Linux x86_64", "Linux", LINUX, intel())),
            true,
        );
        let s = rendered("UNIX_OK", CROS);
        for nav in ["Linux x86_64", "Linux aarch64"] {
            for ch in ["Chrome OS", "Chromium OS"] {
                let c = consistent_client(nav, ch, CROS, intel());
                let v = merge(s.clone(), Some(&c), true);
                assert!(
                    !codes_of(&v).contains(&"consistency.platform"),
                    "{nav} {ch}: {:?}",
                    v.reasons
                );
                assert_eq!(
                    (v.score, v.action),
                    (linux.score, linux.action),
                    "{nav} {ch}: {:?}",
                    v.reasons
                );
                assert!(!worker_names_another_os(&c, "chromeos"), "{nav}");
            }
        }
        // The pair is navigator.platform's: a UA-CH saying Linux under a CrOS
        // UA still conflicts.
        let v = merge(
            s,
            Some(&consistent_client("Linux x86_64", "Linux", CROS, intel())),
            true,
        );
        assert!(
            codes_of(&v).contains(&"consistency.platform"),
            "{:?}",
            v.reasons
        );
    }

    #[test]
    fn platform_spoof_reason_is_anchored() {
        let s = rendered("DARWIN_OK", CHROME_MAC);
        let mac = consistent_client(
            "MacIntel",
            "macOS",
            CHROME_MAC,
            gl(APPLE_GL, METAL_M2, HARDWARE_LIMITS),
        );
        let on = |platform: &str| {
            let mut c = mac.clone();
            c.js.platform = Some(platform.into());
            c
        };
        let spoof_of = |v: &MeVerdict| {
            v.signals
                .iter()
                .find(|x| x.message.starts_with("Platform spoof:"))
                .cloned()
                .unwrap_or_else(|| panic!("{:?}", v.reasons))
        };
        let plain = merge(s.clone(), Some(&on("Win32")), true);
        assert_eq!(
            spoof_of(&plain).message,
            "Platform spoof: navigator.platform=Win32 vs UA-CH=macOS"
        );
        // Without UA-CH the rule cannot fire: its 20 points are the difference.
        let mut no_ch = on("Win32");
        no_ch.js.ua_data_platform = None;
        assert_eq!(plain.score, merge(s.clone(), Some(&no_ch), true).score + 20);

        // Page text naming another branch's keyword keeps the code, the axis
        // and the points.
        for platform in ["Win32 udp egress", "Win32 no risk signals", "Win32 decoy"] {
            let v = merge(s.clone(), Some(&on(platform)), true);
            let spoof = spoof_of(&v);
            assert_eq!(
                (spoof.code, spoof.axis),
                ("consistency.platform", Axis::Automation),
                "{platform}"
            );
            assert_eq!(
                (v.score, v.action, v.anonymity),
                (plain.score, plain.action, 0),
                "{platform}: {:?}",
                v.reasons
            );
            assert!(!v.anonymity_flags.contains(&"UDP leak"), "{platform}");
        }

        // Quoted at most 32 chars, control and other characters as '?'.
        let long = format!("Win32{}", "x".repeat(195));
        let v = merge(s.clone(), Some(&on(&long)), true);
        let quoted = spoof_of(&v).message;
        let shown = quoted
            .strip_prefix("Platform spoof: navigator.platform=")
            .and_then(|r| r.strip_suffix(" vs UA-CH=macOS"))
            .unwrap();
        assert_eq!(shown, &long[..32]);
        let v = merge(s, Some(&on("Win32\u{1b}[2J\"<b>")), true);
        assert_eq!(
            spoof_of(&v).message,
            "Platform spoof: navigator.platform=Win32??2J??b? vs UA-CH=macOS"
        );
        for real in [
            "Win32",
            "MacIntel",
            "Linux x86_64",
            "Linux armv8l",
            "iPhone",
            "Windows",
            "macOS",
            "Chrome OS",
            "Android",
            "Linux",
        ] {
            assert_eq!(shown_platform(real), real);
        }
        assert_eq!(
            detection_signal("Platform spoof: navigator.platform=Win32 decoy vs UA-CH=macOS").code,
            "consistency.platform"
        );
    }

    /// A real Windows Chrome whose page rendered: navigator.platform, UA-CH
    /// and a worker agree with the header.
    #[test]
    fn chromedriver_window_globals_are_a_driver_property() {
        // The probe's token for ChromeDriver 155's window globals, beside the
        // other page tells of three Selenium setups (a matching SYN, a rendered
        // page).
        let s = rendered("WINDOWS_OK", CHROME);
        let with_globals = |mut c: ClientSignals| {
            let without = merge(s.clone(), Some(&c), true);
            c.js.automation_props = vec!["cdc_win_prop".into()];
            let v = merge(s.clone(), Some(&c), true);
            assert!(
                v.signals
                    .iter()
                    .any(|x| x.code == "automation.driver_property"
                        && x.message == "Automation driver properties present: cdc_win_prop"),
                "{:?}",
                v.reasons
            );
            assert_eq!(v.anonymity, 0);
            (
                (without.score, without.action),
                (v.score, v.action),
                v.modalities,
            )
        };
        // Hardened headful (navigator.webdriver false, no headless hint):
        // the driver property alone, the top of the clean band.
        let hardened = agreeing_windows_chrome();
        assert_eq!(
            with_globals(hardened.clone()),
            ((1, "clean"), (25, "clean"), vec![("client", 25)])
        );
        // Hardened --headless=new: the UA's HeadlessChrome beside it.
        let mut headless = hardened.clone();
        headless.js.headless_hints = vec!["headless_ua".into()];
        assert_eq!(
            with_globals(headless),
            ((8, "clean"), (33, "observe"), vec![("client", 33)])
        );
        // Stock headful: navigator.webdriver's 40 beside it.
        let mut stock = hardened.clone();
        stock.js.webdriver = true;
        stock.js.headless_hints = vec!["webdriver_flag".into()];
        assert_eq!(
            with_globals(stock),
            ((40, "observe"), (65, "challenge"), vec![("client", 65)])
        );

        // The reason quotes client-sent names: none re-routes the code (to
        // `none`, which the log drops, or to the anonymity axis).
        let mut forged = hardened;
        forged.js.automation_props = vec![
            "no risk signals".into(),
            "navigator.webdriver".into(),
            "intercepting proxy".into(),
        ];
        let v = merge(s, Some(&forged), true);
        assert_eq!(
            codes_of(&v),
            ["automation.driver_property"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.anonymity), (25, 0));
    }

    fn agreeing_windows_chrome() -> ClientSignals {
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        let view = NavigatorView {
            webgl_renderer: String::new(),
            ua: CHROME.into(),
            platform: "Win32".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            to_string_error: String::new(),
            nan_byte: 0,
            codecs: String::new(),
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c
    }

    fn sorted_codes(v: &MeVerdict) -> Vec<&'static str> {
        let mut codes = codes_of(v);
        codes.sort();
        codes
    }

    #[test]
    fn a_tcp_relay_is_anonymity_with_a_code_of_its_own() {
        // Edge on Android asking for desktop sites sends the same User-Agent,
        // and only a shared worker still says Android: no lie, as below.
        let mut c = agreeing_windows_chrome();
        c.contexts.shared = Some(NavigatorView {
            ua: ANDROID_PHONE.into(),
            platform: "Linux armv81".into(),
            ..Default::default()
        });
        let v = merge(server("UNIX_OK", CHROME), Some(&c), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        // A real Windows Chrome whose TCP connection a Linux machine opened.
        let s = server("UNIX_OK", CHROME);
        let v = merge(s, Some(&agreeing_windows_chrome()), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        assert!(
            v.reasons[0].ends_with("(SYN from a Linux stack, User-Agent says Windows)"),
            "{}",
            v.reasons[0]
        );
        assert_eq!((v.score, v.anonymity_flags.as_slice()), (1, &["relay"][..]));
        // The code is anchored: whatever the fact names, it is the relay.
        for fact in [
            "scanner-shaped SYN",
            "TLS 1.2 via a VPN proxy",
            "datacenter RTT",
        ] {
            let reason = format!(
                "Relay between the browser and us: the page rendered and the browser agrees with itself, but another machine opened the TCP connection ({fact})"
            );
            assert_eq!(detection_signal(&reason).code, "network.tcp_relay");
        }
        // Carrier PEPs relay TCP too: no corroboration of a clamped MSS.
        assert!(!corroborates_reduced_mtu("network.tcp_relay"));
        assert_eq!(
            detection_signal(crate::web_service::OS_MISMATCH_UNDECIDED).code,
            "consistency.os_user_agent"
        );
    }

    #[test]
    fn an_ipad_in_desktop_mode_behind_a_relay_is_not_a_spoof() {
        // Only the page's timezone was changed (an extension); MacIntel over
        // an iPad worker is the device's own, so the SYN stays the relay's.
        let mut c = agreeing_windows_chrome();
        c.js.max_touch_points = 5;
        let view = |platform: &str, timezone: &str| NavigatorView {
            ua: SAFARI_MAC.into(),
            platform: platform.into(),
            timezone: timezone.into(),
            ..Default::default()
        };
        c.contexts.main = view("MacIntel", "Asia/Dubai");
        c.contexts.worker = Some(view("iPad", "Europe/Prague"));
        let (delta, reasons) = score_contexts(&c, &server("DARWIN_OK", SAFARI_MAC));
        assert_eq!(delta, 20);
        let hit = |c: &ClientSignals| {
            let hit = Hit {
                points: delta,
                reasons: reasons.clone(),
                modality: "browser",
                transport: false,
                tcp_stack: false,
                gate: true,
                folded: 0,
                brand: 0,
            };
            contradicts_its_identity(&hit, Some(c), Some(SAFARI_MAC))
        };
        assert!(!hit(&c));
        // The page's own User-Agent, left out or lied about, decides nothing.
        c.contexts.main.ua = String::new();
        assert!(!hit(&c));
        c.contexts.main.ua = SAFARI_MAC.into();
        c.contexts.worker = Some(view("Linux x86_64", "Europe/Prague"));
        assert!(hit(&c));
    }

    #[test]
    fn a_script_that_answers_for_webgl_counts_once() {
        let js = JsLeaks {
            reported: true,
            platform: Some("Win32".into()),
            ..Default::default()
        };
        let mut g = WebGl {
            reported: true,
            vendor: "Google Inc. (NVIDIA)".into(),
            renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
                .into(),
            params: "16384|16384|16384|32767x32767|16|16|WebGL GLSL ES 1.0".into(),
            shader: "hlsl".into(),
            patched: true,
        };
        let score = |g: &WebGl, ua: &str| score_webgl(g, &WebGpu::default(), &js, ua, true);
        let (points, reasons) = score(&g, CHROME);
        assert_eq!((points, reasons.len()), (15, 1), "{reasons:?}");
        assert_eq!(detection_signal(&reasons[0]).code, "browser.gpu");
        assert_eq!(score(&g, FIREFOX_LINUX).0, 0);
        // Safari, whose other WebGL values are not judged.
        let safari = |g: &WebGl| score_webgl(g, &WebGpu::default(), &js, SAFARI_MAC, false);
        assert_eq!(safari(&g).0, 15);
        g.patched = false;
        assert_eq!(safari(&g).0, 0);
        // But no Mac's GPU is Direct3D's; v21 says so too.
        let mac = JsLeaks {
            platform: Some("MacIntel".into()),
            ..js.clone()
        };
        let direct3d = score_webgl(&g, &WebGpu::default(), &mac, SAFARI_MAC, false);
        assert_eq!(direct3d.0, 15, "{direct3d:?}");
        g.patched = true;
        // What the script hides is found: that finding alone.
        g.shader = "spirv".into();
        let (points, reasons) = score(&g, CHROME);
        assert_eq!((points, reasons.len()), (20, 1), "{reasons:?}");
    }

    /// A page whose probe never reported: the server's own evidence scores as
    /// on the first paint, the decoy beacons as on `/me`, and the missing
    /// report adds its 8 only beside automation evidence that neither a relay
    /// or TLS inspection in front of a browser nor an extension's fetches
    /// explain.
    #[test]
    fn an_unreported_page_adds_the_missing_report_only_beside_server_evidence() {
        let points = |v: &MeVerdict| -> Vec<u32> { v.modalities.iter().map(|(_, p)| *p).collect() };
        // A person who closed the tab: the report is listed, nothing scored.
        let v = merge_unreported(server("WINDOWS_OK", CHROME), false);
        assert_eq!((v.score, v.action), (1, "clean"));
        assert_eq!(codes_of(&v), ["behavior.page_without_probe"]);
        assert_eq!(v.reasons, [UNREPORTED_REASON]);
        // A relay in front of a browser, closed as quickly: the undecided
        // SYN alone, capped as on the first paint, observe.
        let relay = server("UNIX_OK", CHROME);
        let v = merge_unreported(relay.clone(), false);
        assert_eq!((v.score, v.action), (50, "observe"));
        assert_eq!(
            codes_of(&v),
            ["consistency.os_user_agent", "behavior.page_without_probe"]
        );
        assert_eq!(v.reasons[0], crate::web_service::OS_MISMATCH_UNREPORTED);
        // A URL scanner: a Linux SYN and a hello without GREASE under a Windows
        // Chrome UA. Both are transport findings, which TLS inspection in front
        // of a browser shows too, so no 8: its first paint's 70, challenge.
        let mut scanner = relay;
        scanner.tls_grease = Some(false);
        let v = merge_unreported(scanner.clone(), false);
        assert_eq!((v.score, v.action, v.gated), (70, "challenge", false));
        assert_eq!(v.modalities, [("net", 70)]);
        assert_eq!(
            codes_of(&v),
            [
                "consistency.os_user_agent",
                "protocol.tls_fingerprint",
                "behavior.page_without_probe"
            ]
        );
        // Windows Chrome behind on-device HTTPS scanning (an antivirus whose
        // hello has no GREASE) in a background tab: the stack alone, clean,
        // as its late `/me` would collapse it into interception.
        let inspected = ServerSignals {
            tls_grease: Some(false),
            ..server("WINDOWS_OK", CHROME)
        };
        let v = merge_unreported(inspected, false);
        assert_eq!((v.score, v.action), (20, "clean"));
        assert_eq!(
            codes_of(&v),
            ["protocol.tls_fingerprint", "behavior.page_without_probe"]
        );
        // Nor beside the beacon conflict Dark Reader's fetches cause where
        // the UA sends no Fetch Metadata (Chromium before 80): every beacon
        // requested without `Sec-Fetch-Dest`.
        let extension = ServerSignals {
            honeypot_css_conflict: true,
            honeypot_css_conflict_unlabelled: true,
            ..server("WINDOWS_OK", &CHROME.replace("Chrome/143.0", "Chrome/79.0"))
        };
        let v = merge_unreported(extension, false);
        assert_eq!((v.score, v.action), (20, "clean"));
        assert_eq!(
            codes_of(&v),
            ["behavior.decoy_trap", "behavior.page_without_probe"]
        );
        // Beside a conflict of labelled requests the 8 counts: no extension's
        // fetch makes one there, a crawler's of every CSS URL does (curl_cffi
        // sends a navigation's tuple on each).
        let crawler = ServerSignals {
            honeypot_css_conflict: true,
            ..server("WINDOWS_OK", CHROME)
        };
        let v = merge_unreported(crawler, false);
        assert_eq!((v.score, v.action), (28, "observe"));
        assert_eq!(
            codes_of(&v),
            ["behavior.decoy_trap", "behavior.page_without_probe"]
        );
        // Beside the CSS engine's report of no pointing device under a
        // desktop UA (a headless browser), the 8 counts.
        let headless = ServerSignals {
            css_pointer: Some("none".into()),
            css_small_screen: Some(false),
            ..server("WINDOWS_OK", CHROME)
        };
        let v = merge_unreported(headless, false);
        assert_eq!((v.score, points(&v)), (20, vec![8, 12]));
        assert_eq!(
            codes_of(&v),
            ["consistency.input_device", "behavior.page_without_probe"]
        );
        // The scanner's hosting network is the anonymity axis only.
        let hosted = merge_unreported(
            ServerSignals {
                datacenter: true,
                asn: Some(13335),
                asn_org: Some("Cloudflare, Inc.".into()),
                ..scanner.clone()
            },
            false,
        );
        assert_eq!((hosted.score, hosted.action), (70, "challenge"));
        assert!(hosted.anonymity > 0);
        assert_eq!(hosted.anonymity_flags, ["datacenter"]);
        // The scanner's first paint scores the same; its prefetch lists no
        // missing report.
        assert_eq!(merge(scanner.clone(), None, false).score, 70);
        let v = merge_unreported(scanner.clone(), true);
        assert_eq!((v.score, points(&v)), (70, vec![70]));
        assert!(!codes_of(&v).contains(&"behavior.page_without_probe"));
        // Beacons for exclusive pointers are the CSS engine's word: a
        // second modality, so the gate lets the block through. Requested
        // with Fetch Metadata they are no extension's, and the 8 counts.
        let v = merge_unreported(
            ServerSignals {
                honeypot_css_conflict: true,
                ..scanner.clone()
            },
            false,
        );
        assert_eq!((v.score, v.action), (98, "block"));
        assert!(codes_of(&v).contains(&"behavior.decoy_trap"));
        // The trap and a page with no decoys need the page's report.
        let quiet = ServerSignals {
            honeypot_trap: true,
            honeypot_loaded: 0,
            ..server("WINDOWS_OK", CHROME)
        };
        let v = merge_unreported(quiet, false);
        assert_eq!(
            (v.score, codes_of(&v)),
            (1, vec!["behavior.page_without_probe"])
        );
        // A tool that says it is one is not expected to run the page.
        let v = merge_unreported(server("UNIX_OK", "curl/8.14.1"), false);
        assert_eq!((v.score, v.action), (26, "observe"));
        assert_eq!(
            codes_of(&v),
            ["browser.non_browser_ua", "behavior.page_without_probe"]
        );
        assert_eq!(
            detection_signal(crate::web_service::OS_MISMATCH_UNREPORTED).code,
            "consistency.os_user_agent"
        );
        assert_eq!(axis_of("behavior.page_without_probe"), Axis::Automation);
        // The reason names the deadline the server waits.
        let secs = crate::honeypot::REPORT_DEADLINE.as_secs();
        assert!(UNREPORTED_REASON.contains(&format!("within {secs} s")));
    }

    #[test]
    fn a_missing_origin_stays_beside_the_relay() {
        // An extension, a proxy or a Firefox pref dropped Origin from the
        // POST: no fact about the browser, so the relay still stands and the
        // missing Origin keeps its own 10 points.
        let mut s = server("UNIX_OK", CHROME);
        s.fetch_metadata_conflict = Some(POST_WITHOUT_ORIGIN_REASON);
        let v = merge(s.clone(), Some(&agreeing_windows_chrome()), true);
        assert_eq!(
            sorted_codes(&v),
            ["network.tcp_relay", "protocol.fetch_metadata"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (10, "clean"), "{:?}", v.reasons);
        // A tuple missing, a navigation's or another shape on the POST, or
        // Sec-Fetch-User off a navigation is the client's own: the browser is
        // not what its UA says, and the SYN mismatch stays.
        for (missing, conflict) in [
            (true, None),
            (true, Some(FETCH_METADATA_NAVIGATION_POST_REASON)),
            (true, Some(FETCH_METADATA_OTHER_REASON)),
            (false, Some(FETCH_USER_OFF_NAVIGATION_REASON)),
        ] {
            let mut spoofed = s.clone();
            spoofed.fetch_metadata_missing = missing;
            spoofed.fetch_metadata_conflict = conflict;
            let v = merge(spoofed, Some(&agreeing_windows_chrome()), true);
            let codes = codes_of(&v);
            assert!(!codes.contains(&"network.tcp_relay"), "{codes:?}");
            assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        }
    }

    #[test]
    fn extra_ip_headers_on_a_relays_syn_are_part_of_the_relay() {
        use crate::p0f_fp::{IpExt, V6_DEST, ip_layer_anomaly};
        // Windows Chrome behind an in-flight Wi-Fi PEP, or zapret's tpws on
        // the router with nfqws adding a header: the clamped MSS, the Linux
        // SYN and its extra IP headers are all the relay's.
        let ip = ip_layer_anomaly(&IpExt {
            v6_ext: V6_DEST,
            v4_opts: 0,
        });
        let mut s = server("UNIX_OK", CHROME);
        (s.mss, s.mtu, s.mtu_reduced) = (Some(1360), Some(1400), true);
        s.syn_ip_anomaly = ip;
        let v = merge(s.clone(), Some(&agreeing_windows_chrome()), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        assert_eq!(v.anonymity_flags, ["relay"]);
        assert!(
            v.reasons[0].ends_with(&format!(
                "(SYN from a Linux stack, User-Agent says Windows; {})",
                ip.unwrap()
            )),
            "{}",
            v.reasons[0]
        );
        // A TLS-inspecting relay is interception naming all of it, and confirms
        // the clamped MSS as it does without the headers.
        s.tls_grease = Some(false);
        let v = merge(s, Some(&agreeing_windows_chrome()), true);
        assert_eq!(
            codes_of(&v),
            ["network.interception", "network.mtu"],
            "{:?}",
            v.reasons
        );
        assert!(v.reasons[0].contains(ip.unwrap()), "{}", v.reasons[0]);
        assert_eq!(v.anonymity_flags, ["TLS interception", "reduced MTU"]);
    }

    #[test]
    fn the_header_os_lie_counts_once() {
        // Linux Chrome under a Windows UA (a UA switcher): UA-CH, navigator.platform
        // and the worker all say Linux, as the SYN does.
        let mut s = server("UNIX_OK", CHROME);
        s.ua_ch_platform_mismatch = true; // 25, net
        let mut c = real_browser_client();
        c.js.platform = Some("Linux x86_64".into()); // 15
        c.js.ua_data_platform = Some("Linux".into());
        c.webgl.renderer =
            "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)".into();
        let linux = NavigatorView {
            ua: "Mozilla/5.0 (X11; Linux x86_64) Chrome/143.0".into(),
            platform: "Linux x86_64".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: NavigatorView {
                ua: CHROME.into(),
                ..linux.clone()
            },
            worker: Some(linux), // 20
            non_native: Vec::new(),
        };
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!((v.score, v.action), (70, "challenge"), "{:?}", v.reasons);
        let codes = codes_of(&v);
        for code in [
            "consistency.os_user_agent",
            "consistency.platform",
            "consistency.navigator_override",
        ] {
            assert!(codes.contains(&code), "{codes:?}");
        }
        // The folded views keep their weight in the gate
        // (`CORROBORATION_FLOOR`): a late image's 6 points reach the block
        // score, the page is the second source.
        let mut late = s.clone();
        late.honeypot_loaded = 4;
        let v = merge(late, Some(&c), true);
        assert_eq!((v.score, v.action), (76, "block"), "{:?}", v.reasons);
        // Other automation evidence still adds up, and both modalities count.
        c.js.headless_hints = vec!["missing_chrome_obj".into(), "no_plugins_api".into()];
        let v = merge(s, Some(&c), true);
        assert_eq!((v.score, v.action), (86, "block"), "{:?}", v.reasons);
    }

    #[test]
    fn a_ua_switchers_grease_brand_counts_once() {
        // Random User-Agent (Switcher) at its defaults: a random Chrome
        // profile, sec-ch-ua and sec-ch-ua-platform set by a header rule with
        // "(Not(A:Brand", navigator replaced in the page only.
        let grease = |mut s: ServerSignals| {
            s.client_hints = Some((15, GREASE_BRAND_REASON.into()));
            s
        };
        // Linux Chrome drawing the Windows profile: the worker says Linux. The
        // header-OS lie, counted once: challenge, not block.
        let mut c = real_browser_client();
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        c.webgl.renderer =
            "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)".into();
        let linux = NavigatorView {
            ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36".into(),
            platform: "Linux x86_64".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: NavigatorView {
                ua: CHROME.into(),
                platform: "Win32".into(),
                ..linux.clone()
            },
            worker: Some(linux.clone()),
            non_native: vec![
                "userAgent".into(),
                "platform".into(),
                "userAgentData".into(),
            ],
        };
        let s = server("UNIX_OK", CHROME);
        let before = merge(s.clone(), Some(&c), true);
        let v = merge(grease(s.clone()), Some(&c), true);
        assert!(
            codes_of(&v).contains(&"consistency.client_hints"),
            "{:?}",
            v.reasons
        );
        assert_eq!(
            (v.score, v.action),
            (before.score, "challenge"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.modalities, before.modalities);

        // Its header rule alone (page script off): the page keeps Linux.
        let mut headers_only = real_browser_client();
        headers_only.ua = Some(linux.ua.clone());
        headers_only.js.platform = Some("Linux x86_64".into());
        headers_only.js.ua_data_platform = Some("Linux".into());
        headers_only.webgl.renderer = c.webgl.renderer.clone();
        headers_only.contexts = Contexts {
            shared: None,
            reported: true,
            main: linux.clone(),
            worker: Some(linux),
            non_native: Vec::new(),
        };
        let before = merge(s.clone(), Some(&headers_only), true);
        let v = merge(grease(s), Some(&headers_only), true);
        assert!(
            codes_of(&v).contains(&"consistency.client_hints"),
            "{:?}",
            v.reasons
        );
        assert_eq!(
            (v.score, v.action),
            (before.score, "challenge"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.modalities, before.modalities);

        // The Windows profile on Windows: the page's UA is the profile's
        // full version, the worker's the browser's own. One rewrite, one
        // finding's points and modality.
        let mut same = agreeing_windows_chrome();
        same.contexts.main.ua = CHROME.replace("Chrome/143.0", "Chrome/143.0.7499.20");
        same.contexts.non_native = vec!["userAgent".into(), "userAgentData".into()];
        let v = merge(grease(server("WINDOWS_OK", CHROME)), Some(&same), true);
        assert_eq!(
            sorted_codes(&v),
            ["consistency.client_hints", "consistency.navigator_override"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (20, "clean"));
        assert_eq!(v.modalities, [("client", 20)]);

        // Its header rule alone (page script off) on the profile's own OS:
        // navigator.userAgent stays the browser's own version.
        let own = CHROME.replace("Chrome/143.0", "Chrome/155.0.0.0");
        let mut header_rule = agreeing_windows_chrome();
        header_rule.ua = Some(own.clone());
        header_rule.contexts.main.ua = own.clone();
        header_rule.contexts.worker.as_mut().unwrap().ua = own;
        let s = server("WINDOWS_OK", CHROME);
        let before = merge(s.clone(), Some(&header_rule), true);
        assert_eq!((before.score, before.action), (18, "clean"));
        let v = merge(grease(s), Some(&header_rule), true);
        assert_eq!(
            sorted_codes(&v),
            ["consistency.client_hints", "consistency.user_agent"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (18, "clean"));
        assert_eq!(v.modalities, [("client", 18)]);

        // Page script on, no worker view: the replaced userAgent getter is
        // the content script's trace.
        let mut no_worker = agreeing_windows_chrome();
        no_worker.contexts.worker = None;
        no_worker.contexts.non_native = vec!["userAgent".into(), "userAgentData".into()];
        let v = merge(grease(server("WINDOWS_OK", CHROME)), Some(&no_worker), true);
        assert_eq!(
            sorted_codes(&v),
            ["consistency.client_hints", "consistency.navigator_override"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (15, "clean"));
        assert_eq!(v.modalities, [("client", 15)]);
        // Imitated plugins are not a UA rewrite: both count.
        no_worker.contexts.non_native = vec!["chrome.app".into(), "plugins".into()];
        let v = merge(grease(server("WINDOWS_OK", CHROME)), Some(&no_worker), true);
        assert_eq!((v.score, v.action), (30, "observe"), "{:?}", v.reasons);
        // A profile that is the browser's own UA string: the worker agrees,
        // the replaced getter is still the content script's.
        let mut own_ua = agreeing_windows_chrome();
        own_ua.contexts.non_native = vec!["userAgent".into()];
        let v = merge(grease(server("WINDOWS_OK", CHROME)), Some(&own_ua), true);
        assert_eq!((v.score, v.action), (15, "clean"), "{:?}", v.reasons);
        assert_eq!(v.modalities, [("client", 15)]);

        // Stealth's CDP override reaches the worker: its toString wrapper
        // and the brand are two findings.
        let mut stealth = agreeing_windows_chrome();
        stealth.contexts.main.to_string_error = "Cannot read properties of null".into();
        stealth.contexts.worker.as_mut().unwrap().to_string_error =
            "Function.prototype.toString requires that 'this' be a Function".into();
        let v = merge(grease(server("WINDOWS_OK", CHROME)), Some(&stealth), true);
        assert_eq!(
            sorted_codes(&v),
            ["automation.native_patch", "consistency.client_hints"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (35, "observe"));
    }

    #[test]
    fn a_ua_switchers_trace_never_lowers_its_brands_points() {
        let grease = |mut s: ServerSignals| {
            s.client_hints = Some((15, GREASE_BRAND_REASON.into()));
            s
        };
        // The switcher's header rule alone on the profile's own OS:
        // navigator.userAgent is the browser's own version.
        let own = CHROME.replace("Chrome/143.0", "Chrome/155.0.0.0");
        let header_rule = |mut c: ClientSignals| {
            c.ua = Some(own.clone());
            c.contexts.main.ua = own.clone();
            c.contexts.worker.as_mut().unwrap().ua = own.clone();
            c
        };
        // Beside a full client bucket (webdriver 40, a driver property 25,
        // capped at 70 with the trace's 18), the server's brand keeps its 15
        // and the trace adds its 3 beyond them: 15 + 68, where moving the brand
        // into the capped bucket would give 70, below the brand alone.
        let mut driven = agreeing_windows_chrome();
        driven.js.webdriver = true;
        driven.js.automation_props = vec!["cdc_win_prop".into()];
        let s = server("WINDOWS_OK", CHROME);
        let brand = merge(grease(s.clone()), Some(&driven), true);
        let trace = merge(s.clone(), Some(&header_rule(driven.clone())), true);
        assert_eq!((brand.score, trace.score), (80, 70));
        let v = merge(grease(s), Some(&header_rule(driven)), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "automation.driver_property",
                "automation.webdriver",
                "consistency.client_hints",
                "consistency.user_agent"
            ],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (83, "block"));

        // Nor the gate. Beside a client bucket full without it (a driver
        // property, a permission anomaly, two headless hints, a Linux
        // navigator.platform; no webdriver), the brand is the second source;
        // reporting the trace keeps it so, where moving the brand into the
        // trace's modality would leave one source and a challenge.
        let mut bot = agreeing_windows_chrome();
        bot.js.automation_props = vec!["cdc_win_prop".into()];
        bot.js.permission_anomaly = true;
        bot.js.headless_hints = vec!["missing_chrome_obj".into(), "no_plugins_api".into()];
        bot.js.platform = Some("Linux x86_64".into());
        let s = grease(server("WINDOWS_OK", CHROME));
        let brand = merge(s.clone(), Some(&bot), true);
        assert_eq!(
            (brand.score, brand.action),
            (85, "block"),
            "{:?}",
            brand.reasons
        );
        assert_eq!(brand.modalities, [("client", 70), ("net", 15)]);
        let v = merge(s, Some(&header_rule(bot)), true);
        assert!(
            codes_of(&v).contains(&"consistency.user_agent"),
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (85, "block"), "{:?}", v.reasons);
        assert_eq!(v.modalities, brand.modalities);

        // Behind a Linux SYN (a proxy VPN app): the trace names the header's
        // OS, so neither it nor its brand is the header-OS lie. Both stay
        // beside the mismatch with the trace's 18, as without the brand: the
        // brand never takes the trace's modality out of the gate either.
        let s = server("UNIX_OK", CHROME);
        let c = header_rule(agreeing_windows_chrome());
        let without = merge(s.clone(), Some(&c), true);
        assert_eq!((without.score, without.action), (88, "block"));
        let v = merge(grease(s), Some(&c), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "consistency.client_hints",
                "consistency.os_user_agent",
                "consistency.user_agent"
            ],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (88, "block"));
        assert_eq!(v.modalities, without.modalities);
    }

    #[test]
    fn a_relay_needs_a_laid_out_page_hidden_or_not() {
        // A hidden Chrome 133+ page asks for no lazy image until it is shown,
        // then for the in-view ones and never the trap: shown before the
        // verdict, it is the relay like any other page.
        let s = server("UNIX_OK", CHROME);
        let mut c = agreeing_windows_chrome();
        c.assets.page_hidden = true;
        let v = merge(s.clone(), Some(&c), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        assert_eq!((v.score, v.action), (1, "clean"));
        // With an enterprise no-PDF policy on top: no headless tell beside
        // it, nothing. A GPU-less VDI (WARP) instead: its own points only.
        let mut no_pdf = c.clone();
        no_pdf.js.plugins = 0;
        no_pdf.js.pdf_viewer_enabled = Some(false);
        let v = merge(s.clone(), Some(&no_pdf), true);
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        let mut vdi = c.clone();
        vdi.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS);
        let v = merge(s.clone(), Some(&vdi), true);
        assert_eq!(
            sorted_codes(&v),
            ["browser.software_gpu", "network.tcp_relay"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (WARP_POINTS, "clean"));

        // Still hidden at the verdict, its in-view decoys not asked for:
        // nothing shows a layout. The mismatch stays, undecided, out of the
        // block gate. The probe holds its first verdict until the page has
        // been shown (botguard-probe.js `seen()`), so a real browser lands
        // here only when it stayed hidden for 7.5 to 9 minutes, or a forger
        // does.
        let mut early = s.clone();
        early.honeypot_in_view = false;
        let v = merge(early, Some(&c), true);
        assert_eq!(
            codes_of(&v),
            ["consistency.os_user_agent"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (70, "challenge"));

        // Every image asked for, the trap too, on a page that says it was
        // hidden under a Chrome 143 UA: no trap points (the claim keeps them
        // off), but no relay.
        let mut every_image = s.clone();
        every_image.honeypot_trap = true;
        let v = merge(every_image.clone(), Some(&c), true);
        assert_eq!(
            codes_of(&v),
            ["consistency.os_user_agent"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (70, "challenge"));

        // Chrome 132 and older request every lazy image while hidden, the
        // trap too (Chrome for Testing 120, 131, 132 minimized; 133 none).
        // The hidden claim is the client's, so it does not excuse the trap
        // under any UA: a background tab of one behind a relay stays
        // undecided, as a forger claiming it would.
        const CHROME_132: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
        let mut old = every_image.clone();
        old.user_agent = Some(CHROME_132.into());
        let with_ua = |ua: &str| {
            let mut client = c.clone();
            client.contexts.main.ua = ua.into();
            client.contexts.worker.as_mut().unwrap().ua = ua.into();
            client
        };
        let mut old_client = with_ua(CHROME_132);
        let v = merge(old.clone(), Some(&old_client), true);
        assert_eq!(
            codes_of(&v),
            ["consistency.os_user_agent"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (70, "challenge"));
        // A Firefox background tab requests its in-view decoys, never the
        // trap (Firefox 158). (The Chrome ClientHello
        // under its UA makes the relay interception.)
        const FIREFOX: &str =
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0";
        let mut firefox = s.clone();
        firefox.user_agent = Some(FIREFOX.into());
        let v = merge(firefox.clone(), Some(&with_ua(FIREFOX)), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        firefox.honeypot_trap = true;
        let v = merge(firefox, Some(&with_ua(FIREFOX)), true);
        assert!(
            codes_of(&v).contains(&"consistency.os_user_agent"),
            "{:?}",
            v.reasons
        );

        // In a visible tab the trap is a scraper's: it scores too, whatever
        // the Chrome version.
        old_client.assets.page_hidden = false;
        for (server, client) in [(every_image, agreeing_windows_chrome()), (old, old_client)] {
            let v = merge(server, Some(&client), true);
            let codes = codes_of(&v);
            assert!(codes.contains(&"behavior.decoy_trap"), "{codes:?}");
            assert!(codes.contains(&"consistency.os_user_agent"), "{codes:?}");
        }
    }

    #[test]
    fn a_tls_inspecting_relay_is_judged_like_a_tcp_relay() {
        // Windows Chrome behind a Linux TLS-inspecting proxy (Squid ssl-bump,
        // FortiGate): the proxy's SYN and its ClientHello without GREASE.
        let mut s = server("UNIX_OK", CHROME);
        s.tls_grease = Some(false); // 20
        // The AlwaysOpenPdfExternally policy that often comes with such a
        // proxy is no headless tell alone: one finding names the proxy.
        let mut no_pdf = agreeing_windows_chrome();
        no_pdf.js.plugins = 0;
        no_pdf.js.pdf_viewer_enabled = Some(false);
        let v = merge(s.clone(), Some(&no_pdf), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert_eq!((v.score, v.action), (1, "clean"));
        // A GPU-less VDI (WARP) behind it: still the proxy, and WARP keeps
        // its own 8 beside it (`soft_environment`).
        let mut vdi = agreeing_windows_chrome();
        vdi.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS); // 8
        let v = merge(s.clone(), Some(&vdi), true);
        assert_eq!(
            sorted_codes(&v),
            ["browser.software_gpu", "network.interception"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (WARP_POINTS, "clean"));

        // A decoy still loading instead: still the proxy, and the late image
        // keeps its own points.
        let mut loading = s.clone();
        loading.honeypot_loaded = 4;
        let v = merge(loading, Some(&agreeing_windows_chrome()), true);
        assert_eq!(
            codes_of(&v),
            ["network.interception", "behavior.asset_honeypot"],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (6, "clean"));

        // Nothing else: one finding for the proxy, naming the stacks.
        let v = merge(s.clone(), Some(&agreeing_windows_chrome()), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert!(
            v.reasons[0].contains("(SYN from a Linux stack, User-Agent says Windows; "),
            "{}",
            v.reasons[0]
        );
        assert_eq!(v.score, 1);

        // The worker timed out: undecided. The proxy's mismatches are not a
        // block modality.
        let mut slow = vdi;
        slow.contexts.worker = None;
        let v = merge(s, Some(&slow), true);
        assert!(codes_of(&v).contains(&"consistency.os_user_agent"));
        assert_eq!(v.action, "challenge", "{} {:?}", v.score, v.reasons);
    }

    #[test]
    fn a_vdi_behind_tls_inspection_keeps_only_its_soft_finding() {
        // Windows Chrome on a GPU-less VDI (WARP) behind TLS inspection: the
        // proxy's own SYN, or a Windows one (an inspecting AV on the VDI),
        // and its ClientHello without GREASE (20). WARP says where the
        // browser runs, not what it is: one finding names the path and WARP
        // keeps its 8, as a missing Origin keeps its 10.
        let mut vdi = agreeing_windows_chrome();
        vdi.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS);
        for label in ["UNIX_OK", "WINDOWS_OK"] {
            let mut s = server(label, CHROME);
            s.tls_grease = Some(false);
            let v = merge(s.clone(), Some(&vdi), true);
            assert_eq!(
                sorted_codes(&v),
                ["browser.software_gpu", "network.interception"],
                "{label}: {:?}",
                v.reasons
            );
            assert_eq!((v.score, v.action), (WARP_POINTS, "clean"), "{label}");
            assert!(v.anonymity_flags.contains(&"TLS interception"), "{label}");
            s.fetch_metadata_conflict = Some(POST_WITHOUT_ORIGIN_REASON);
            let v = merge(s, Some(&vdi), true);
            assert_eq!(
                sorted_codes(&v),
                [
                    "browser.software_gpu",
                    "network.interception",
                    "protocol.fetch_metadata"
                ],
                "{label}: {:?}",
                v.reasons
            );
            assert_eq!((v.score, v.action), (WARP_POINTS + 10, "clean"));
        }

        // No other finding gets the same pass: the proxy's TLS keeps its 20
        // beside it. WARP's string over SwiftShader's limits (one finding,
        // 28: a replaced renderer), SwiftShader itself, no WebGL renderer
        // (headless Firefox on a GPU-less host), hardwareConcurrency 0, no
        // OPFS, and WARP beside the notification state.
        let mut s = server("UNIX_OK", CHROME);
        s.tls_grease = Some(false);
        let with = |f: fn(&mut ClientSignals)| {
            let mut c = agreeing_windows_chrome();
            f(&mut c);
            c
        };
        for (c, code, score) in [
            (
                with(|c| c.webgl = gl("Google Inc. (Microsoft)", WARP_GL, SWIFTSHADER_LIMITS)),
                "browser.software_gpu",
                48,
            ),
            (
                with(|c| c.webgl = gl("Google Inc. (Google)", SWIFTSHADER_GL, SWIFTSHADER_LIMITS)),
                "automation.headless_hint",
                45,
            ),
            (with(|c| c.webgl = gl("", "", "")), "browser.gpu", 26),
            (
                with(|c| c.js.hardware_concurrency = 0),
                "browser.hardware_concurrency",
                28,
            ),
            (
                with(|c| {
                    c.storage.opfs = false;
                    c.storage.error = Some("no_opfs".into());
                }),
                "browser.storage",
                30,
            ),
            (
                with(|c| {
                    c.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS);
                    c.js.permission_anomaly = true;
                }),
                "automation.permission_inconsistency",
                38,
            ),
        ] {
            let v = merge(s.clone(), Some(&c), true);
            let codes = codes_of(&v);
            assert!(codes.contains(&code), "{code}: {codes:?}");
            assert!(
                codes.contains(&"protocol.tls_fingerprint"),
                "{code}: {codes:?}"
            );
            assert!(
                !codes.contains(&"network.interception"),
                "{code}: {codes:?}"
            );
            assert_eq!(
                (v.score, v.action),
                (score, "observe"),
                "{code}: {:?}",
                v.reasons
            );
        }

        // The people those cancel cases cost, clean on a direct path:
        // SwiftShader on a GPU-less Windows (Chrome 143 and older, the
        // EnableUnsafeSwiftShader policy), no WebGL on a GPU-less Linux (Chrome
        // has no software WebGL there) and in a Firefox fork that turns WebGL
        // off (LibreWolf). No WebGL stays out: it is headless Firefox's default
        // and one switch away for a driven Chromium (`--disable-webgl`,
        // `--disable-3d-apis`: no context in Chrome 155).
        let no_webgl = || gl("", "", "");
        let mut linux = agreeing_windows_chrome();
        linux.webgl = no_webgl();
        linux.js.platform = Some("Linux x86_64".into());
        linux.js.ua_data_platform = Some("Linux".into());
        for view in [&mut linux.contexts.main]
            .into_iter()
            .chain(linux.contexts.worker.as_mut())
        {
            view.ua = LINUX_CHROME.into();
            view.platform = "Linux x86_64".into();
        }
        let mut librewolf = rendered_firefox();
        librewolf.webgl = no_webgl();
        let mut firefox_direct = firefox_with_curls_hello();
        let own = crate::stack_fp::captured::get("firefox158").parse();
        firefox_direct.ja4 = Some(crate::tls_fp::ja4(&own).0);
        firefox_direct.tls_marks = Some(own.marks());
        firefox_direct.tls_non_chromium_suites = false;
        let swiftshader =
            with(|c| c.webgl = gl("Google Inc. (Google)", SWIFTSHADER_GL, SWIFTSHADER_LIMITS));
        let mut linux_inspected = server("UNIX_OK", LINUX_CHROME);
        linux_inspected.tls_grease = Some(false);
        for (direct, inspected, c, code, scores) in [
            (
                server("UNIX_OK", LINUX_CHROME),
                linux_inspected,
                &linux,
                "browser.gpu",
                (6, 26),
            ),
            (
                firefox_direct,
                firefox_with_curls_hello(),
                &librewolf,
                "browser.gpu",
                (6, 36),
            ),
            (
                server("WINDOWS_OK", CHROME),
                s.clone(),
                &swiftshader,
                "automation.headless_hint",
                (25, 45),
            ),
        ] {
            let v = merge(direct, Some(c), true);
            assert_eq!(codes_of(&v), [code], "{:?}", v.reasons);
            assert_eq!((v.score, v.action), (scores.0, "clean"), "{:?}", v.reasons);
            let v = merge(inspected, Some(c), true);
            let codes = codes_of(&v);
            assert!(codes.contains(&code), "{codes:?}");
            assert!(codes.contains(&"protocol.tls_fingerprint"), "{codes:?}");
            assert!(!codes.contains(&"network.interception"), "{codes:?}");
            assert_eq!(
                (v.score, v.action),
                (scores.1, "observe"),
                "{:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn privacy_extensions_behind_a_relay_keep_their_own_points() {
        let s = server("UNIX_OK", CHROME);
        // Getter wrappers (JShelter, Chameleon, CanvasBlocker).
        let mut wrapped = agreeing_windows_chrome();
        wrapped.contexts.non_native = vec!["navigator.hardwareConcurrency".into()];
        // A timezone spoofer reaches the page, not the worker.
        let mut zoned = agreeing_windows_chrome();
        zoned.contexts.main.timezone = "America/New_York".into();
        // Link-hint clicks (Vimium, Surfingkeys) and a spoofed screen size.
        let mut hinted = agreeing_windows_chrome();
        hinted.interaction.reported = true;
        hinted.interaction.untrusted = 3;
        hinted.interaction.untrusted_types = vec!["click".into()];
        for (c, finding, points) in [
            (wrapped, "consistency.navigator_override", 15),
            (zoned, "consistency.navigator_override", 20),
            (hinted, "automation.synthetic_input", 10),
        ] {
            let v = merge(s.clone(), Some(&c), true);
            let mut want = vec![finding, "network.tcp_relay"];
            want.sort();
            assert_eq!(sorted_codes(&v), want, "{:?}", v.reasons);
            assert_eq!((v.score, v.action), (points, "clean"));
        }

        // A worker that names another platform is the header lie: 70 stays.
        let mut spoof = agreeing_windows_chrome();
        spoof.contexts.worker.as_mut().unwrap().platform = "Linux x86_64".into();
        let v = merge(s, Some(&spoof), true);
        assert!(codes_of(&v).contains(&"consistency.os_user_agent"));
        assert_eq!(v.score, 70, "{:?}", v.reasons);
    }

    #[test]
    fn a_consent_click_faster_than_reaction_beside_a_relay_is_a_spoof() {
        // No person presses the notice's button within 150 ms of it painting,
        // and a relay cannot press it: the SYN's 70 stays beside the tell.
        let s = server("UNIX_OK", CHROME);
        let clicked = |devtools_presses| {
            let mut c = agreeing_windows_chrome();
            c.interaction = Interaction {
                reported: true,
                devtools_presses,
                fast_consent: 1,
                viewport_height: 947,
                ..Interaction::default()
            };
            c
        };
        // Playwright's click (pressure 0.5), then Puppeteer's (pressure 0):
        // both tells of one press, counted once.
        for (c, want, score) in [
            (
                clicked(0),
                &["automation.instant_click", "consistency.os_user_agent"][..],
                80,
            ),
            (
                clicked(1),
                &[
                    "automation.devtools_input",
                    "automation.instant_click",
                    "consistency.os_user_agent",
                ][..],
                90,
            ),
        ] {
            let v = merge(s.clone(), Some(&c), true);
            assert_eq!(sorted_codes(&v), want, "{:?}", v.reasons);
            assert_eq!((v.score, v.action), (score, "block"), "{:?}", v.reasons);
        }
    }

    #[test]
    fn human_edges_beside_a_relay_keep_their_own_points() {
        // Findings people cause too, which are never decisive, decide nothing
        // about the relay: a bookmarklet or a Vimium key that activates the
        // page, an assistive extension clicking through chrome.debugger,
        // Vivaldi as "Chrome" on Windows N.
        let s = server("UNIX_OK", CHROME);
        let input = |f: fn(&mut Interaction)| {
            let mut c = agreeing_windows_chrome();
            c.interaction.reported = true;
            c.interaction.viewport_height = 947;
            f(&mut c.interaction);
            c
        };
        let mut brand = s.clone();
        brand.chrome_brand = true;
        let mut vivaldi = agreeing_windows_chrome();
        vivaldi.contexts.main.codecs = "010001".into();
        vivaldi.contexts.worker.as_mut().unwrap().codecs = "010001".into();
        for (server, c, code, points) in [
            (
                s.clone(),
                input(|i| i.activation_no_input = true),
                "automation.activation_no_input",
                15,
            ),
            (
                s.clone(),
                input(|i| i.devtools_presses = 1),
                "automation.devtools_input",
                20,
            ),
            (brand, vivaldi, "consistency.media_codecs", 15),
        ] {
            let v = merge(server, Some(&c), true);
            assert_eq!(
                sorted_codes(&v),
                [code, "network.tcp_relay"],
                "{:?}",
                v.reasons
            );
            assert_eq!((v.score, v.action), (points, "clean"), "{code}");
        }
    }

    #[test]
    fn a_slow_relay_stays_out_of_the_block_gate() {
        // The worker timed out over a satellite PEP and one decoy is still
        // loading; a GPU-less VDI (WARP) on top.
        let mut s = server("UNIX_OK", CHROME);
        s.honeypot_loaded = 4;
        let mut c = agreeing_windows_chrome();
        c.contexts.worker = None;
        c.webgl = gl("Google Inc. (Microsoft)", WARP_GL, HARDWARE_LIMITS);
        let v = merge(s, Some(&c), true);
        assert_eq!(
            sorted_codes(&v),
            [
                "behavior.asset_honeypot",
                "browser.software_gpu",
                "consistency.os_user_agent"
            ],
            "{:?}",
            v.reasons
        );
        assert_eq!((v.score, v.action), (84, "challenge"));
    }

    #[test]
    fn an_undecided_body_never_weakens_the_verdict_without_the_syn() {
        // A non-browser client (no GREASE) wearing a Windows Chrome UA from a
        // Linux host fetches the decoys and posts a sloppy forged body: no
        // worker, headless tells. The body leaves the OS mismatch undecided,
        // but what blocked before the SYN had an OS family still blocks.
        let mut c = ClientSignals::default();
        c.js.reported = true;
        c.js.platform = Some("Win32".into());
        c.js.ua_data_platform = Some("Windows".into());
        c.js.headless_hints = vec![
            "missing_chrome_obj".into(),
            "no_plugins_api".into(),
            "swiftshader".into(),
        ];
        c.js.plugins = 0;
        c.js.pdf_viewer_enabled = Some(false);
        c.webgl.renderer = "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)".into();
        let verdict = |label: &str, grease: bool, loaded: u8| {
            let mut s = server(label, CHROME);
            s.tls_grease = Some(grease);
            s.honeypot_loaded = loaded;
            s.css_pointer = None;
            merge(s, Some(&c), true)
        };
        // The TLS mismatch beside the client.
        for loaded in [5, 4] {
            let before = verdict("TCP_VALID", false, loaded);
            assert_eq!(before.action, "block", "{:?}", before.reasons);
            let v = verdict("UNIX_OK", false, loaded);
            assert!(codes_of(&v).contains(&"consistency.os_user_agent"));
            assert_eq!(v.action, "block", "{loaded}: {:?}", v.reasons);
        }
        // The partial decoy load is no second source beside the client
        // (`CORROBORATION_FLOOR`), with the SYN or without it.
        for label in ["TCP_VALID", "UNIX_OK"] {
            let v = verdict(label, true, 4);
            assert_eq!(v.action, "challenge", "{label}: {:?}", v.reasons);
        }
        // The client alone: undecided keeps the mismatch out of the gate.
        assert_eq!(verdict("TCP_VALID", true, 5).action, "challenge");
        let v = verdict("UNIX_OK", true, 5);
        assert_eq!((v.score, v.action), (100, "challenge"), "{:?}", v.reasons);
    }

    // ---- HTTP/3: the page load's /ws ClientHello ----

    /// Full Chrome 155's fresh `/ws` hello, as `apply_app_rtt` hands it over.
    fn ws_hello() -> SiblingHello {
        let [full, _] = crate::stack_fp::captured::chrome155_ws();
        SiblingHello {
            ja4: crate::tls_fp::ja4(&full).0,
            grease: full.has_grease,
            marks: Some(full.marks()),
            legacy: crate::tls_fp::legacy_classes(&full.ciphers),
            non_chromium_suites: crate::stack_fp::non_chromium_suites(full.ciphers.clone()),
            captured_at: 0,
        }
    }

    /// `s` as an HTTP/3 `/me`: its own exact hello is Chrome's QUIC one (no
    /// TLS GREASE), and `sibling` its page load's `/ws` hello.
    fn over_h3(mut s: ServerSignals, sibling: Option<SiblingHello>) -> ServerSignals {
        s.protocol = "h3";
        s.ja4 = Some("q13d0311h3_55b375c5d22e_x".into());
        s.tls_grease = Some(false);
        s.tls_alpn = vec!["h3".into()];
        if let Some(hello) = sibling {
            s.apply_sibling_hello(&hello);
        }
        s
    }

    fn android_chrome(label: &str) -> ServerSignals {
        let mut s = server(label, CHROME_ANDROID);
        s.css_pointer = Some("coarse".into());
        s.css_small_screen = Some(true);
        s
    }

    /// Android Chrome whose page rendered and whose worker agreed.
    fn agreeing_android_chrome() -> ClientSignals {
        let mut c = phone_client();
        let view = NavigatorView {
            ua: CHROME_ANDROID.into(),
            platform: "Linux armv81".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 8,
            timezone: "Europe/Berlin".into(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c
    }

    #[test]
    fn an_http3_visit_is_judged_by_its_websocket_hello() {
        for (s, c) in [
            (server("WINDOWS_OK", CHROME), agreeing_windows_chrome()),
            (android_chrome("UNIX_OK"), agreeing_android_chrome()),
        ] {
            let with = over_h3(s.clone(), Some(ws_hello()));
            assert!(with.sibling_hello.is_some());
            assert!(tcp_hello(&with).is_some_and(|h| !h.own));
            let without = over_h3(s, None);
            for client in [None, Some(&c)] {
                let v = merge(with.clone(), client, client.is_some());
                let base = merge(without.clone(), client, client.is_some());
                let codes = codes_of(&v);
                assert!(!codes.contains(&"protocol.tls_fingerprint"), "{codes:?}");
                assert!(!codes.contains(&"network.interception"), "{codes:?}");
                assert_eq!(
                    (v.score, v.action, v.anonymity),
                    (base.score, base.action, base.anonymity),
                    "{:?}",
                    v.reasons
                );
            }
        }
    }

    #[test]
    fn a_foreign_websocket_hello_on_http3_is_a_tls_stack_finding() {
        let mut no_worker = agreeing_windows_chrome();
        no_worker.contexts.worker = None;
        let mut firefox_no_worker = rendered_firefox();
        firefox_no_worker.contexts.worker = None;
        let base = merge(
            over_h3(server("WINDOWS_OK", CHROME), None),
            Some(&no_worker),
            true,
        );
        assert_eq!(base.score, 1, "{:?}", base.reasons);
        let firefox = |sibling| over_h3(server("UNIX_OK", FIREFOX_LINUX), sibling);
        let base = merge(firefox(None), Some(&firefox_no_worker), true);
        assert_eq!(base.score, 1, "{:?}", base.reasons);
        // The finding's points, as the verdict's score.
        let judged = |sibling: SiblingHello, ua: &str| {
            let (s, c) = if ua == FIREFOX_LINUX {
                (firefox(Some(sibling)), &firefox_no_worker)
            } else {
                (over_h3(server("WINDOWS_OK", ua), Some(sibling)), &no_worker)
            };
            let v = merge(s, Some(c), true);
            let tls: Vec<_> = v
                .signals
                .iter()
                .filter(|x| x.code == "protocol.tls_fingerprint")
                .collect();
            assert_eq!(tls.len(), 1, "{:?}", v.reasons);
            assert_eq!(tls[0].axis, Axis::Automation);
            (v.score, tls[0].message.clone())
        };

        // No GREASE: 20, and the tls_spoof line names the /ws JA4.
        let no_grease = SiblingHello {
            grease: false,
            ..ws_hello()
        };
        let s = over_h3(server("WINDOWS_OK", CHROME), Some(no_grease.clone()));
        assert_eq!(
            tcp_hello(&s).unwrap().spoof_fields(),
            format!("ja4={} hello=ws", no_grease.ja4)
        );
        let (points, reason) = judged(no_grease.clone(), CHROME);
        assert_eq!(points, 20, "{reason}");
        assert!(reason.contains("no GREASE"), "{reason}");
        // Another cipher set (OpenSSL's): 30.
        let curl = SiblingHello {
            ja4: "t13d1517h1_1d37bd780c83_2295c334e001".into(),
            non_chromium_suites: true,
            ..ws_hello()
        };
        let (points, reason) = judged(curl.clone(), CHROME);
        assert_eq!(points, 30, "{reason}");
        assert!(
            reason.starts_with("TLS ClientHello on this page's WebSocket connections"),
            "{reason}"
        );
        // Below TLS 1.3: 12.
        let tls12 = SiblingHello {
            ja4: "t12d1517h1_8daaf6152771_2295c334e001".into(),
            ..ws_hello()
        };
        assert_eq!(judged(tls12, CHROME).0, 12);
        // Under a Firefox UA, NSS's marks: Chromium's hello has no
        // record_size_limit. An NSS hello offering RC4 is the legacy part.
        let (points, reason) = judged(ws_hello(), FIREFOX_LINUX);
        assert_eq!(points, 30, "{reason}");
        assert!(reason.contains("record_size_limit"), "{reason}");
        let rc4 = SiblingHello {
            marks: Some(crate::tls_fp::MARK_RECORD_SIZE_LIMIT),
            legacy: crate::tls_fp::LEGACY_RC4,
            ..ws_hello()
        };
        let (points, reason) = judged(rc4, FIREFOX_LINUX);
        assert_eq!(points, 25, "{reason}");
        assert!(reason.starts_with(LEGACY_REASON), "{reason}");

        // Joined with a QUIC part of the same weight, still a TLS finding,
        // never the anonymity-axis protocol.http3.
        let mut s = over_h3(server("WINDOWS_OK", CHROME), Some(curl));
        s.quic_stack = Some((
            30,
            "QUIC transport parameters are not Chromium's (no GREASE parameter)".into(),
        ));
        let v = merge(s, Some(&no_worker), true);
        assert_eq!(
            codes_of(&v),
            ["protocol.tls_fingerprint"],
            "{:?}",
            v.reasons
        );
        assert!(
            v.reasons[0].contains("QUIC transport parameters"),
            "{:?}",
            v.reasons
        );

        // Rendered with an agreeing worker: the proxy, not a bot.
        let s = over_h3(server("WINDOWS_OK", CHROME), Some(no_grease));
        let v = merge(s, Some(&agreeing_windows_chrome()), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert_eq!(v.score, 1);
        assert_eq!(v.anonymity_flags, ["TLS interception"]);
    }

    #[test]
    fn roaming_on_http3_with_its_websocket_hello_stays_unflagged() {
        // A SIM roaming: the carrier's tunnel clamps the MSS (an MSS-only
        // VPN label); the real /ws hello must neither confirm it nor read as
        // interception.
        let mut s = android_chrome("UNIX_VPN");
        s.mss = Some(1380);
        s.mtu = Some(1420);
        s.mtu_reduced = true;
        let c = agreeing_android_chrome();
        let with = merge(over_h3(s.clone(), Some(ws_hello())), Some(&c), true);
        let without = merge(over_h3(s, None), Some(&c), true);
        let codes = codes_of(&with);
        assert!(!codes.contains(&"network.interception"), "{codes:?}");
        assert!(!codes.contains(&"network.vpn_proxy"), "{codes:?}");
        for flag in ["VPN", "TLS interception"] {
            assert!(
                !with.anonymity_flags.contains(&flag),
                "{:?}",
                with.anonymity_flags
            );
        }
        assert_eq!(
            (with.score, with.anonymity, &with.anonymity_flags),
            (without.score, without.anonymity, &without.anonymity_flags)
        );
    }

    #[test]
    fn a_websocket_hello_never_stands_in_on_tcp() {
        let mut no_worker = agreeing_windows_chrome();
        no_worker.contexts.worker = None;
        let no_grease = SiblingHello {
            grease: false,
            ..ws_hello()
        };
        // A TCP /me whose own hello was missed stays unjudged.
        let mut s = server("WINDOWS_OK", CHROME);
        (s.ja4, s.ja4_exact, s.tls_grease, s.tls_marks) = (None, false, None, None);
        s.apply_sibling_hello(&no_grease);
        assert_eq!(s.sibling_hello, None);
        s.sibling_hello = Some(no_grease.clone());
        assert!(tcp_hello(&s).is_none());
        let v = merge(s, Some(&no_worker), true);
        assert!(
            !codes_of(&v).contains(&"protocol.tls_fingerprint"),
            "{:?}",
            v.reasons
        );
        // Over HTTP/3 a headless UA's, an unjudged Safari's, or a judged one's
        // whose `/ws` hello was never captured, is not judged: none is taken,
        // so none is logged nor counted as TLS evidence.
        let headless = CHROME.replace("Chrome/", "HeadlessChrome/");
        let uncaptured = uncaptured_ws_safaris();
        for (label, ua) in [
            ("WINDOWS_OK", headless.as_str()),
            ("DARWIN_OK", SAFARI_28),
            ("DARWIN_OK", SAFARI_16),
        ]
        .into_iter()
        .chain(uncaptured.iter().map(|ua| ("DARWIN_OK", ua.as_str())))
        {
            let mut s = over_h3(server(label, ua), Some(no_grease.clone()));
            assert_eq!(s.sibling_hello, None, "{ua}");
            s.sibling_hello = Some(no_grease.clone());
            assert!(tcp_hello(&s).is_none(), "{ua}");
            assert_eq!(grease_rule(&s).0, 0);
        }
        // An iOS Safari 18-27's is taken over HTTP/3 only.
        let mut s = iphone_safari("DARWIN_OK");
        (s.ja4, s.ja4_exact, s.tls_grease, s.tls_marks) = (None, false, None, None);
        s.apply_sibling_hello(&safari_ws_hello());
        assert_eq!(s.sibling_hello, None);
        let s = over_h3(iphone_safari("DARWIN_OK"), Some(safari_ws_hello()));
        assert!(tcp_hello(&s).is_some_and(|h| !h.own));
    }

    #[test]
    fn a_websocket_hello_counts_as_tls_evidence_once() {
        let tls = |s: ServerSignals| {
            let v = merge(s, None, false);
            v.evidence_families.iter().filter(|f| **f == "tls").count()
        };
        let s = over_h3(server("WINDOWS_OK", CHROME), Some(ws_hello()));
        assert_eq!(tls(s.clone()), 1);
        let mut no_quic_hello = s.clone();
        no_quic_hello.ja4_exact = false;
        assert_eq!(tls(no_quic_hello.clone()), 1);
        no_quic_hello.sibling_hello = None;
        assert_eq!(tls(no_quic_hello), 0);
        // An iOS Safari 18-27's is judged, so it is evidence; an unjudged
        // one's, or a macOS Safari's, is not.
        let mut safari = over_h3(iphone_safari("DARWIN_OK"), Some(safari_ws_hello()));
        safari.ja4_exact = false;
        assert_eq!(tls(safari), 1);
        for ua in [SAFARI_28, SAFARI_26] {
            let mut other = over_h3(server("DARWIN_OK", ua), Some(safari_ws_hello()));
            other.ja4_exact = false;
            assert_eq!(tls(other), 0, "{ua}");
        }
    }

    /// iOS Safari 27.0's `/ws` hello (`safari270_ios_ws`), as
    /// `apply_app_rtt` hands it over.
    fn safari_ws_hello() -> SiblingHello {
        let ch = crate::stack_fp::captured::get("safari270_ios_ws").parse();
        SiblingHello {
            ja4: crate::tls_fp::ja4(&ch).0,
            grease: ch.has_grease,
            marks: Some(ch.marks()),
            legacy: ch
                .ciphers
                .iter()
                .fold(0, |m, &c| m | crate::tls_fp::legacy_class(c)),
            non_chromium_suites: crate::stack_fp::non_chromium_suites(ch.ciphers.clone()),
            captured_at: 0,
        }
    }

    /// Safari UAs whose `/ws` hello was never captured: macOS Safari 26 and
    /// 27 (and iPadOS's desktop mode, which sends a Mac UA), iOS Safari 17.
    fn uncaptured_ws_safaris() -> [String; 3] {
        let iphone = crate::stack_fp::captured::IPHONE_SAFARI_27;
        [
            SAFARI_26.to_owned(),
            SAFARI_26.replace("Version/26.0", "Version/27.0"),
            iphone.replace("Version/27.0", "Version/17.6"),
        ]
    }

    const SAFARI_28: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/28.0 Safari/605.1.15";
    const SAFARI_16: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15";

    /// iOS Safari 27 on a phone: touch, a small screen.
    fn iphone_safari(label: &str) -> ServerSignals {
        let mut s = server(label, crate::stack_fp::captured::IPHONE_SAFARI_27);
        s.css_pointer = Some("coarse".into());
        s.css_small_screen = Some(true);
        s
    }

    /// iOS Safari 27 whose page rendered and whose worker agreed.
    fn rendered_iphone() -> ClientSignals {
        let mut c = phone_client();
        c.js.platform = Some("iPhone".into());
        c.js.ua_data_platform = None;
        c.webgl.vendor = "Apple Inc.".into();
        c.webgl.renderer = "Apple GPU".into();
        let view = NavigatorView {
            ua: crate::stack_fp::captured::IPHONE_SAFARI_27.into(),
            platform: "iPhone".into(),
            languages: vec!["en-US".into()],
            hardware_concurrency: 4,
            timezone: "Europe/Prague".into(),
            to_string_error: String::new(),
            ..Default::default()
        };
        c.contexts = Contexts {
            shared: None,
            reported: true,
            main: view.clone(),
            worker: Some(view),
            non_native: Vec::new(),
        };
        c
    }

    /// iOS Safari over HTTP/3: its page load's `/ws` hello, by its cipher hash,
    /// GREASE and version (never its ALPN).
    #[test]
    fn an_http3_safari_visit_is_judged_by_its_websocket_hello() {
        let ios_18 =
            crate::stack_fp::captured::IPHONE_SAFARI_27.replace("Version/27.0", "Version/18.6");
        let mut iphone_18 = iphone_safari("DARWIN_OK");
        iphone_18.user_agent = Some(ios_18.clone());
        let mut rendered_18 = rendered_iphone();
        rendered_18.contexts.main.ua = ios_18.clone();
        rendered_18.contexts.worker.as_mut().unwrap().ua = ios_18;
        for (server, rendered) in [
            (iphone_safari("DARWIN_OK"), rendered_iphone()),
            (iphone_18, rendered_18),
        ] {
            let ua = server.user_agent.clone().unwrap();
            let mut no_worker = rendered.clone();
            no_worker.contexts.worker = None;
            // Its own: nothing, rendered or not.
            let with = over_h3(server.clone(), Some(safari_ws_hello()));
            assert!(with.sibling_hello.is_some(), "{ua}");
            let without = over_h3(server.clone(), None);
            for client in [None, Some(&rendered)] {
                let v = merge(with.clone(), client, true);
                let base = merge(without.clone(), client, true);
                let codes = codes_of(&v);
                assert!(!codes.contains(&"protocol.tls_fingerprint"), "{codes:?}");
                assert!(!codes.contains(&"network.interception"), "{codes:?}");
                assert_eq!(
                    (v.score, v.action, v.anonymity),
                    (base.score, base.action, base.anonymity),
                    "{ua}: {:?}",
                    v.reasons
                );
            }
            // Chromium's /ws hello: another cipher set, 30.
            let s = over_h3(server.clone(), Some(ws_hello()));
            let v = merge(s, Some(&no_worker), true);
            assert_eq!(
                codes_of(&v),
                ["protocol.tls_fingerprint"],
                "{:?}",
                v.reasons
            );
            assert_eq!(v.score, 30, "{:?}", v.reasons);
            assert!(
                v.reasons[0].starts_with(
                    "TLS ClientHello on this page's WebSocket connections is not WebKit's"
                ),
                "{:?}",
                v.reasons
            );
            // No GREASE beside it: one finding at the higher weight.
            let curl = SiblingHello {
                grease: false,
                ..ws_hello()
            };
            let s = over_h3(server.clone(), Some(curl.clone()));
            let v = merge(s, Some(&no_worker), true);
            assert_eq!((v.score, v.reasons.len()), (30, 1), "{:?}", v.reasons);
            assert!(v.reasons[0].contains("no GREASE"), "{:?}", v.reasons);
            // Rendered with an agreeing worker: a TLS-inspecting proxy.
            let s = over_h3(server, Some(curl));
            let v = merge(s, Some(&rendered), true);
            assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
            assert_eq!(v.score, 1);
        }
    }

    /// macOS Safari (and iOS 15.4-17) over HTTP/3: no `/ws` hello of theirs was
    /// captured, so none is judged, not even another stack's, rendered or not.
    #[test]
    fn an_http3_safari_visit_without_a_captured_websocket_hello_is_not_judged() {
        let curl = SiblingHello {
            grease: false,
            ..ws_hello()
        };
        for ua in uncaptured_ws_safaris() {
            let (mut s, mut rendered) = if ua.contains("(iPhone;") {
                (iphone_safari("DARWIN_OK"), rendered_iphone())
            } else {
                (safari_server(), rendered_safari())
            };
            s.user_agent = Some(ua.clone());
            rendered.contexts.main.ua = ua.clone();
            rendered.contexts.worker.as_mut().unwrap().ua = ua.clone();
            let without = over_h3(s.clone(), None);
            for hello in [ws_hello(), curl.clone(), safari_ws_hello()] {
                let with = over_h3(s.clone(), Some(hello));
                assert_eq!(with.sibling_hello, None, "{ua}");
                for client in [None, Some(&rendered)] {
                    let v = merge(with.clone(), client, true);
                    let base = merge(without.clone(), client, true);
                    let codes = codes_of(&v);
                    for code in ["protocol.tls_fingerprint", "network.interception"] {
                        assert!(!codes.contains(&code), "{ua}: {codes:?}");
                    }
                    let outcome = |v: &MeVerdict| (v.score, v.action, v.anonymity);
                    assert_eq!(outcome(&v), outcome(&base), "{ua}: {:?}", v.reasons);
                    assert_eq!(v.anonymity_flags, base.anonymity_flags, "{ua}");
                }
            }
        }
    }

    /// No false interception when Safari gives up h2 on a host: `/me` then
    /// comes over HTTP/1.1 on Safari's own hello offering `http/1.1` alone, its
    /// WebSocket hello.
    #[test]
    fn safaris_own_http1_hello_is_not_a_finding() {
        let mut iphone_26 = iphone_safari("DARWIN_OK");
        iphone_26.user_agent = Some(
            crate::stack_fp::captured::IPHONE_SAFARI_27.replace("Version/27.0", "Version/26.0"),
        );
        for (name, mut s, rendered) in [
            ("safari270_ios_ws", iphone_26, rendered_iphone()),
            (
                "safari270_ios_ws",
                iphone_safari("DARWIN_OK"),
                rendered_iphone(),
            ),
            ("webkit_ios18_ws", safari_server(), rendered_safari()),
        ] {
            let ch = crate::stack_fp::captured::get(name).parse();
            s.protocol = "h1";
            s.ja4 = Some(crate::tls_fp::ja4(&ch).0);
            s.tls_grease = Some(ch.has_grease);
            s.tls_alpn = ch.alpns.clone();
            s.tls_semantic_issues = ch.semantic_issues;
            s.tls_marks = Some(ch.marks());
            s.tls_non_chromium_suites = crate::stack_fp::non_chromium_suites(ch.ciphers.clone());
            let mut bare = s.clone();
            bare.ja4 = None;
            for client in [None, Some(&rendered)] {
                let v = merge(s.clone(), client, true);
                let codes = codes_of(&v);
                assert!(
                    !codes.contains(&"protocol.tls_fingerprint"),
                    "{name}: {codes:?}"
                );
                assert!(
                    !codes.contains(&"network.interception"),
                    "{name}: {codes:?}"
                );
                let base = merge(bare.clone(), client, true);
                assert_eq!(
                    (v.score, v.anonymity),
                    (base.score, base.anonymity),
                    "{name}: {:?}",
                    v.reasons
                );
            }
        }
    }

    /// Safari's QUIC hello without GREASE under an iOS Safari UA
    /// (`stack_fp::webkit_quic_mismatch`): a QUIC stack finding, and on a
    /// rendered page a QUIC-only interception that confirms no clamped MSS.
    #[test]
    fn a_quic_hello_without_grease_under_ios_safari_is_a_quic_stack_finding() {
        let iphone = crate::stack_fp::captured::IPHONE_SAFARI_27;
        let quic = |label: &str| {
            let mut s = over_h3(iphone_safari(label), Some(safari_ws_hello()));
            s.quic_stack = crate::stack_fp::webkit_quic_mismatch(iphone, false);
            assert!(s.quic_stack.is_some());
            s
        };
        let mut no_worker = rendered_iphone();
        no_worker.contexts.worker = None;
        let v = merge(quic("DARWIN_OK"), Some(&no_worker), true);
        assert_eq!(
            codes_of(&v),
            ["protocol.quic_fingerprint"],
            "{:?}",
            v.reasons
        );
        assert_eq!(v.score, 30, "{:?}", v.reasons);
        // Rendered on a carrier-clamped path (an LTE carrier's MSS 1344): the
        // interception does not confirm the MSS-only label.
        let mut clamped = quic("DARWIN_VPN");
        (clamped.mss, clamped.mtu, clamped.mtu_reduced) = (Some(1344), Some(1384), true);
        let v = merge(clamped, Some(&rendered_iphone()), true);
        assert_eq!(codes_of(&v), ["network.interception"], "{:?}", v.reasons);
        assert!(
            !v.anonymity_flags.contains(&"VPN"),
            "{:?}",
            v.anonymity_flags
        );
        // Over HTTP/2 the part is not scored.
        let mut h2 = iphone_safari("DARWIN_OK");
        h2.quic_stack = crate::stack_fp::webkit_quic_mismatch(iphone, false);
        let v = merge(h2, Some(&no_worker), true);
        assert!(
            !codes_of(&v).contains(&"protocol.quic_fingerprint"),
            "{:?}",
            v.reasons
        );
    }

    const LINUX_GL: &str =
        "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)";

    /// `ua` over an exact 180 ms handshake of `label` whose SYN ticks at
    /// `hz`, as the page load's three `/ws` SYNs agreed.
    fn clocked(label: &str, ua: &str, hz: u16) -> ServerSignals {
        let mut s = server(label, ua);
        (s.rtt_ms, s.rtt_exact, s.tcp_clock_hz) = (Some(180.0), true, Some(hz));
        s.ws_tcp_clock_hz = Some(hz);
        s
    }

    /// A desktop Linux Chromium 155 page over a `hz` clock; the page reports
    /// an x86-64 desktop: UA-CH `x86`, `Linux x86_64` in page and worker, no
    /// touch points.
    fn linux_desktop(hz: u16) -> (ServerSignals, ClientSignals) {
        let mut c = consistent_client(
            "Linux x86_64",
            "Linux",
            LINUX_CHROME,
            gl("Google Inc. (NVIDIA)", LINUX_GL, HARDWARE_LIMITS),
        );
        c.uach = "x86:64::".into();
        (clocked("UNIX_OK", LINUX_CHROME, hz), c)
    }

    #[test]
    fn jiffies_clock_under_a_desktop_linux_chromium_page_is_a_relay() {
        let (s, c) = linux_desktop(1000);
        let base = merge(s, Some(&c), true);
        assert_eq!(base.server.tcp_clock_class, "ms");
        assert_eq!(
            (base.anonymity, codes_of(&base).len()),
            (0, 0),
            "{:?}",
            base.reasons
        );
        let (s, c) = linux_desktop(100);
        let v = merge(s, Some(&c), true);
        assert_eq!(v.server.tcp_clock_class, "jiffies");
        assert_eq!(codes_of(&v), ["network.tcp_relay"], "{:?}", v.reasons);
        let relay = &v.signals[0];
        assert!(
            relay.message.starts_with("Relay between the browser and us: the TCP connection came from a system whose TCP timestamps tick at 100 Hz"),
            "{}",
            relay.message
        );
        assert!(
            relay.message.ends_with("Chrome 155 supports"),
            "{}",
            relay.message
        );
        assert_eq!(relay.axis, Axis::Anonymity);
        assert_eq!(
            (v.anonymity, v.anonymity_flags.as_slice()),
            (10, ["relay"].as_slice())
        );
        assert_eq!(
            (v.score, v.action, &v.modalities),
            (base.score, base.action, &base.modalities)
        );
        assert_eq!(
            v.site_risk,
            SiteRisk {
                usual: 1,
                government: 1,
                financial: 2,
            }
        );
        assert_eq!(v.site_risk, contextual_site_risk(v.score, 10));
    }

    #[test]
    fn clock_relay_gates() {
        let (s, c) = linux_desktop(100);
        let fires = |s: &ServerSignals, c: &ClientSignals| clock_relay(s, Some(c), true).is_some();
        assert!(fires(&s, &c));
        // The first paint, and a POST whose probe never ran.
        let get = merge(s.clone(), None, false);
        assert!(
            !codes_of(&get).contains(&"network.tcp_relay"),
            "{:?}",
            get.reasons
        );
        assert_eq!(clock_relay(&s, Some(&c), false), None);
        let mut silent = c.clone();
        silent.js.reported = false;
        assert!(!fires(&s, &silent));
        // Not a desktop Linux Chromium 120+ UA: ChromeOS, Android, a Fire
        // tablet's and Samsung DeX's desktop UAs, Chrome 119, Firefox.
        for ua in [
            "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            ANDROID_PHONE,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Silk/130.4.1 like Chrome/130.0.6723.102 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
            FIREFOX_LINUX,
        ] {
            assert!(!fires(&clocked("UNIX_OK", ua, 100), &c), "{ua}");
        }
        // The SYN not a Unix stack's (`os_user_agent` judges those).
        assert!(!fires(&clocked("WINDOWS_OK", CHROME, 100), &c));
        for label in ["DARWIN_OK", "OS_MISMATCH"] {
            let mut other = s.clone();
            other.p0f_label = label.into();
            assert!(!fires(&other, &c), "{label}");
        }
        let mut hints = s.clone();
        hints.ua_ch_platform_mismatch = true;
        assert!(!fires(&hints, &c));
        // The page does not report an x86-64 desktop (an Android tablet in
        // desktop mode).
        let page = |edit: fn(&mut ClientSignals)| {
            let mut c = c.clone();
            edit(&mut c);
            c
        };
        for other in [
            page(|c| c.js.max_touch_points = 5),
            page(|c| c.js.platform = Some("Linux armv8l".into())),
            page(|c| c.uach = "arm:64::".into()),
            page(|c| c.uach = String::new()),
            page(|c| c.contexts.worker.as_mut().unwrap().platform = "Linux aarch64".into()),
        ] {
            assert!(!fires(&s, &other), "{:?} {:?}", other.js, other.uach);
        }
        // A worker that did not answer is no report against it.
        assert!(fires(&s, &page(|c| c.contexts.worker = None)));
        // The clocks: a 1 ms one, a /ws reading of another class, /ws SYNs
        // that disagree.
        assert!(!fires(&linux_desktop(1000).0, &c));
        let mut ws_ms = s.clone();
        ws_ms.ws_tcp_clock_hz = Some(1000);
        assert!(!fires(&ws_ms, &c));
        let mut mixed = s.clone();
        mixed.ws_tcp_clock_mixed = true;
        assert!(!fires(&mixed, &c));
        // The own reading alone never fires, as no /ws reading may veto it:
        // a 1 ms clock 20 ms away whose ACK a queue held 35 ms reads 364 Hz
        // over a 55 ms handshake beside three /ws ones of 20 ms (`Unread`),
        // and one 180 ms away reads 100 Hz beside /ws readings of `ms`, `ms`
        // and a handshake under 50 ms (`Unread` too).
        let mut queued = s.clone();
        (queued.rtt_ms, queued.tcp_clock_hz) = (Some(55.0), Some(364));
        (queued.ws_tcp_clock_hz, queued.ws_tcp_rtt_ms) = (None, Some(20.0));
        assert_eq!(load_clock_class(&queued), "jiffies");
        assert!(!fires(&queued, &c));
        let mut own_only = s.clone();
        own_only.ws_tcp_clock_hz = None;
        assert!(!fires(&own_only, &c));
        let v = merge(own_only, Some(&c), true);
        assert!(
            !codes_of(&v).contains(&"network.tcp_relay"),
            "{:?}",
            v.reasons
        );
        assert_eq!(v.server.tcp_clock_class, "jiffies");
        // An own handshake too short to read leaves the /ws SYNs to decide.
        let mut short = s.clone();
        short.rtt_ms = Some(40.0);
        assert!(fires(&short, &c));
        // Over h3 the /ws SYNs alone decide; the stand-in copied from the
        // first one is not this connection's own clock.
        let mut h3 = s.clone();
        (h3.protocol, h3.rtt_exact, h3.rtt_ms, h3.ws_tcp_clock_hz) = ("h3", false, None, None);
        assert!(!fires(&h3, &c));
        h3.ws_tcp_clock_hz = Some(100);
        assert!(fires(&h3, &c));
        // One relay finding per page load: beside the interception collapse
        // the clock adds none.
        let mut proxied = s.clone();
        proxied.tls_grease = Some(false);
        let v = merge(proxied, Some(&c), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"network.interception"), "{codes:?}");
        assert!(!codes.contains(&"network.tcp_relay"), "{codes:?}");
    }

    #[test]
    fn a_clock_relay_never_confirms_an_mss_only_vpn_label() {
        let (_, c) = linux_desktop(100);
        let s = ServerSignals {
            mss: Some(1276),
            mtu: Some(1316),
            mtu_reduced: true,
            ..clocked("UNIX_VPN", LINUX_CHROME, 100)
        };
        let v = merge(s, Some(&c), true);
        let codes = codes_of(&v);
        assert!(codes.contains(&"network.tcp_relay"), "{codes:?}");
        assert!(!codes.contains(&"network.vpn_proxy"), "{codes:?}");
        assert!(!codes.contains(&"network.mtu"), "{codes:?}");
    }

    #[test]
    fn the_clock_reason_keeps_its_code() {
        let (s, c) = linux_desktop(100);
        for (major, hz) in [(120, 100), (155, 300), (120, 300), (155, 100)] {
            let ua = LINUX_CHROME.replace("Chrome/155", &format!("Chrome/{major}"));
            let s = clocked("UNIX_OK", &ua, hz);
            let reason = clock_relay(&s, Some(&c), true).unwrap();
            assert!(
                reason.contains(&format!("{hz} Hz"))
                    && reason.contains(&format!("Chrome {major} "))
            );
            let signal = detection_signal(&reason);
            assert_eq!(
                (signal.code, signal.axis),
                ("network.tcp_relay", Axis::Anonymity)
            );
            assert_eq!(anonymity_of(&[(10, reason)]), (10, vec!["relay"]));
        }
        // The rate is the connection's own when there is one, else the /ws
        // SYNs' median.
        let mut both = s;
        both.ws_tcp_clock_hz = Some(250);
        assert!(
            clock_relay(&both, Some(&c), true)
                .unwrap()
                .contains(" 100 Hz")
        );
        both.rtt_exact = false;
        assert!(
            clock_relay(&both, Some(&c), true)
                .unwrap()
                .contains(" 250 Hz")
        );
    }

    #[test]
    fn the_load_clock_class_is_set_for_every_verdict() {
        let (_, c) = linux_desktop(100);
        let without = |s: &ServerSignals| ServerSignals {
            tcp_clock_hz: None,
            ws_tcp_clock_hz: None,
            ws_tcp_clock_mixed: false,
            ..s.clone()
        };
        let same_findings = |s: ServerSignals, client: Option<&ClientSignals>, post: bool| {
            let base = merge(without(&s), client, post);
            let v = merge(s, client, post);
            let drop_clock = |v: &MeVerdict| {
                codes_of(v)
                    .into_iter()
                    .filter(|c| *c != "network.tcp_clock")
                    .collect::<Vec<_>>()
            };
            assert_eq!(drop_clock(&v), drop_clock(&base), "{:?}", v.reasons);
            v.server.tcp_clock_class
        };
        for (label, ua) in [
            ("UNIX_OK", FIREFOX_LINUX),
            ("UNIX_OK", ANDROID_PHONE),
            ("UNIX_OK", CHROME),
        ] {
            let s = clocked(label, ua, 100);
            assert_eq!(same_findings(s.clone(), Some(&c), true), "jiffies", "{ua}");
            assert_eq!(same_findings(s, None, false), "jiffies", "{ua}");
        }
        let get = clocked("UNIX_OK", LINUX_CHROME, 100);
        assert_eq!(same_findings(get, None, false), "jiffies");
        let ms = clocked("UNIX_OK", LINUX_CHROME, 1000);
        assert_eq!(same_findings(ms, Some(&c), true), "ms");
        let mut other = clocked("UNIX_OK", LINUX_CHROME, 24);
        other.rtt_ms = Some(1000.0);
        assert_eq!(same_findings(other, Some(&c), true), "other");
        let mut split = clocked("UNIX_OK", LINUX_CHROME, 100);
        split.ws_tcp_clock_hz = Some(1000);
        assert_eq!(same_findings(split, Some(&c), true), "mixed");
        let mut mixed = clocked("UNIX_OK", LINUX_CHROME, 1000);
        mixed.ws_tcp_clock_mixed = true;
        assert_eq!(same_findings(mixed, Some(&c), true), "mixed");
        let unread = without(&clocked("UNIX_OK", LINUX_CHROME, 100));
        assert_eq!(same_findings(unread, Some(&c), true), "-");
        // Serialized beside the rate; the /ws mix flag is not.
        let json =
            serde_json::to_value(merge(clocked("UNIX_OK", CHROME, 100), None, false)).unwrap();
        assert_eq!(json["server"]["tcp_clock_class"], "jiffies");
        assert_eq!(json["server"]["ws_tcp_clock_hz"], 100);
        assert!(json["server"].get("ws_tcp_clock_mixed").is_none());
    }
}
