//! Request-flow tests. The HTTPS router ([`build_app`]) and the HTTP/3
//! dispatcher ([`h3_server::route`]) are driven in-process the way
//! `botguard-probe.js` drives them — page, honeypot tiles, `POST /me`, `POST
//! /api/fp/observation` — with the browser's request headers, and with TCP
//! handshakes replayed as Ethernet frames through the real passive parser
//! ([`P0fFp::ingest_ethernet`]). Assertions are on what the visitor is told:
//! signal codes, actions and the score behind them.

use crate::bot_score;
use crate::h3_server;
use crate::honeypot::{Media, Role};
use crate::web_service::{AppState, build_app};
use axum::{Router, body::Body, extract::ConnectInfo};
use etherparse::{
    IpFragOffset, IpHeaders, IpNumber, Ipv4Header, Ipv4HeaderSlice, Ipv6Extensions, Ipv6Header,
    Ipv6RawExtHeader, PacketBuilder, TcpOptionElement,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version, header};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tower::ServiceExt;

const CHROME_WINDOWS: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const CHROME_LINUX: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const FIREFOX_WINDOWS: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0";
const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15";
const CURL: &str = "curl/8.14.1";
/// Windows' WARP adapter as ANGLE names it: a GPU-less Windows.
const WARP_RENDERER: &str =
    "ANGLE (Microsoft, Microsoft Basic Render Driver (0x0000008C) Direct3D11 vs_5_0 ps_5_0, D3D11)";
const HOST: &str = "bot.pwn-all.com";
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 13);
const SERVER_IP6: Ipv6Addr = Ipv6Addr::new(0x2a02, 0x4780, 0x12, 0xea33, 0, 0, 0, 1);

fn peer(last: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, last], port))
}

/// A native IPv6 client (2001:db8::/32, documentation).
fn peer6(last: u16, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last), port))
}

/// The honeypot token a served page embeds, as the probe reads it.
fn page_token(html: &str) -> String {
    html.split("/h/")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("page embeds honeypot tiles")
        .to_owned()
}

/// The `Sec-Fetch-*` headers a client sends after the page load.
#[derive(Clone, Copy, PartialEq)]
enum SecFetch {
    /// Chrome's: a navigation's tuple and `Sec-Fetch-User` on `/`, the image
    /// tuple on tiles, the page's same-origin `fetch()` tuple elsewhere.
    Browser,
    /// Site `none`, Mode `navigate`, Dest `document` and `Sec-Fetch-User: ?1`
    /// on every request, as curl_cffi's Chrome profiles send them
    /// (libcurl-impersonate's defaults) and a person opening a URL does.
    Navigation,
    /// The page's same-origin `fetch()` tuple on tiles too (Dest `empty`,
    /// Mode `cors`): Dark Reader's fetches of the decoy beacons, as Chrome 155
    /// and Firefox 158 send them.
    Script,
    /// None of the four (python-requests, Go, curl).
    Absent,
}

/// One page load by one client: the token its page embedded, and every request
/// it makes afterwards from the same connection.
struct Visit {
    state: AppState,
    app: Router,
    peer: SocketAddr,
    ua: &'static str,
    /// Value of `sec-ch-ua-platform`, as Chrome derives it from its own OS.
    ch_platform: Option<&'static str>,
    /// `sec-ch-ua` in place of the Chromium brands sent beside `ch_platform`.
    sec_ch_ua: Option<&'static str>,
    /// The TLS server name the client's connections asked for.
    sni: Option<&'static str>,
    /// `Sec-Fetch-User: ?1` on every request, as curl_cffi's Chrome profiles
    /// send it; Chrome sends it on the user's navigation only. Read with
    /// `SecFetch::Browser` only: `Navigation` always sends it, `Absent` never.
    sends_sec_fetch_user: bool,
    /// The `Sec-Fetch-*` shape of every request; `sends_sec_fetch_user` adds
    /// to `SecFetch::Browser` only.
    sec_fetch: SecFetch,
    /// `Origin` on its POSTs, as every browser sends it.
    sends_origin: bool,
    /// `Accept-Language` on every request; the headless shell sends none.
    accept_language: Option<&'static str>,
    /// Headers a proxy on the path adds to every request.
    extra_headers: Vec<(&'static str, &'static str)>,
    /// What its TCP connection sent first after TLS (its HTTP/2 preface), as
    /// the listener's tap recorded it; `None`: not recorded.
    tcp_prefix: Option<crate::stack_fp::ConnPrefix>,
    /// The ClientHello of its QUIC connection, as the h3 listener's tap read it.
    quic_hello: Option<std::sync::Arc<crate::quic_hello::QuicHello>>,
    /// Its QUIC connection's original Destination Connection ID, as quinn
    /// names the connection.
    quic_dcid: Option<h3_server::OrigDstCid>,
    /// Its QUIC connection's HTTP/3 preface, as the h3 stream tap read it.
    preface: Option<crate::h3_tap::H3Tap>,
    /// Its QUIC connection's RTT, as `h3_server` reads it from quinn for a
    /// POST.
    quic_rtt: Option<h3_server::QuicRtt>,
    /// What its TCP and its QUIC connection asked for so far, as
    /// `stack_fp::WithPrefix` and `h3_server` note it.
    tcp_conn: crate::stack_fp::ConnRequests,
    quic_conn: crate::stack_fp::ConnRequests,
    token: String,
    /// The page as served, decoy markup included.
    html: String,
}

impl Visit {
    /// The `sec-ch-ua-platform` Chrome sends under `ua`; Firefox and Safari
    /// send no client hints.
    fn ch_platform(ua: &str) -> Option<&'static str> {
        if ua.contains("Firefox/") {
            None
        } else if ua.contains("Windows") {
            Some("\"Windows\"")
        } else if ua.contains("Linux") {
            Some("\"Linux\"")
        } else {
            None
        }
    }

    /// Load `/` over HTTP/2 and keep the page's honeypot token, as the probe does.
    async fn start(state: &AppState, peer: SocketAddr, ua: &'static str) -> Self {
        Visit::start_as(state, peer, ua, Version::HTTP_2).await
    }

    /// [`Visit::start`] over `version`.
    async fn start_as(
        state: &AppState,
        peer: SocketAddr,
        ua: &'static str,
        version: Version,
    ) -> Self {
        // As deployed, the QUIC listener is up and Alt-Svc is advertised.
        bot_score::set_h3_enabled(true);
        let mut visit = Self::without_page(state, peer, ua);
        let (status, headers, body) = visit.tcp_as(version, Method::GET, "/", Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        let alt_svc = headers.get("alt-svc").and_then(|v| v.to_str().ok());
        assert!(
            alt_svc.is_some_and(|v| v.contains("h3")),
            "page must advertise h3"
        );
        let html = String::from_utf8(body).unwrap();
        visit.token = page_token(&html);
        visit.html = html;
        visit
    }

    fn without_page(state: &AppState, peer: SocketAddr, ua: &'static str) -> Self {
        Visit {
            state: state.clone(),
            app: build_app(state.clone()),
            peer,
            ua,
            ch_platform: Visit::ch_platform(ua),
            sec_ch_ua: None,
            sni: Some(HOST),
            sends_sec_fetch_user: false,
            sec_fetch: SecFetch::Browser,
            sends_origin: true,
            accept_language: Some("en-US,en;q=0.9"),
            extra_headers: Vec::new(),
            tcp_prefix: None,
            quic_hello: None,
            quic_dcid: None,
            preface: None,
            quic_rtt: None,
            tcp_conn: Default::default(),
            quic_conn: Default::default(),
            token: String::new(),
            html: String::new(),
        }
    }

    /// Tiles of this page whose role matches `pick`.
    fn tiles(&self, pick: impl Fn(Role) -> bool) -> Vec<u8> {
        let tiles = self.state.honeypot.tiles_where(&self.token, pick);
        assert!(!tiles.is_empty(), "page has no such tile");
        tiles
    }

    /// The images a rendering browser must fetch: eager and lazy-in-view.
    fn required_tiles(&self) -> Vec<u8> {
        self.tiles(|r| matches!(r, Role::Eager | Role::LazyInView))
    }

    /// What desktop Chrome fetches: the required images plus the
    /// `pointer: fine` CSS beacon.
    fn browser_tiles(&self) -> Vec<u8> {
        self.tiles(|r| matches!(r, Role::Eager | Role::LazyInView | Role::Css(Media::Fine)))
    }

    /// Every `<img src>` in the served HTML, as a scraper reads the page.
    fn img_tiles_in_html(&self) -> Vec<u8> {
        self.html
            .split("<img ")
            .skip(1)
            .filter_map(|tag| {
                let src = tag.split("src=\"").nth(1)?.split('"').next()?;
                src.rsplit('/').next()?.strip_suffix(".bmp")?.parse().ok()
            })
            .collect()
    }

    /// The headers Chrome attaches to this kind of request.
    fn browser_headers(&self, method: &Method, path: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, self.ua.parse().unwrap());
        if let Some(languages) = self.accept_language {
            h.insert(header::ACCEPT_LANGUAGE, languages.parse().unwrap());
        }
        const CHROMIUM_BRANDS: &str = "\"Chromium\";v=\"145\", \"Not:A-Brand\";v=\"99\"";
        if let Some(brands) = self.sec_ch_ua.or(self.ch_platform.map(|_| CHROMIUM_BRANDS)) {
            h.insert("sec-ch-ua", brands.parse().unwrap());
        }
        if let Some(platform) = self.ch_platform {
            h.insert("sec-ch-ua-mobile", "?0".parse().unwrap());
            h.insert("sec-ch-ua-platform", platform.parse().unwrap());
        }
        let navigation = path == "/" || self.sec_fetch == SecFetch::Navigation;
        if self.sec_fetch != SecFetch::Absent {
            let (site, mode, dest) = if navigation {
                ("none", "navigate", "document")
            } else if path.starts_with("/h/") && self.sec_fetch != SecFetch::Script {
                ("same-origin", "no-cors", "image")
            } else {
                ("same-origin", "cors", "empty")
            };
            h.insert("sec-fetch-site", site.parse().unwrap());
            h.insert("sec-fetch-mode", mode.parse().unwrap());
            h.insert("sec-fetch-dest", dest.parse().unwrap());
            if navigation || self.sends_sec_fetch_user {
                h.insert("sec-fetch-user", "?1".parse().unwrap());
            }
        }
        if *method == Method::POST {
            h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
            if self.sends_origin {
                h.insert(header::ORIGIN, format!("https://{HOST}").parse().unwrap());
            }
        }
        for (name, value) in &self.extra_headers {
            h.insert(*name, value.parse().unwrap());
        }
        h
    }

    /// A request on this visit's HTTP/2 connection (`:authority`, no Host header).
    async fn tcp(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        self.tcp_as(Version::HTTP_2, method, path, body).await
    }

    /// [`Visit::tcp`] over `version`: HTTP/1.1 sends a Host header.
    async fn tcp_as(
        &self,
        version: Version,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let res = self.tcp_response_as(version, method, path, body).await;
        let (parts, body) = res.into_parts();
        // Reading the body to the end is what "delivered" means for a tile.
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        (parts.status, parts.headers, bytes.to_vec())
    }

    /// [`Visit::tcp`] up to the response head; its body not read yet.
    async fn tcp_response(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> http::Response<Body> {
        self.tcp_response_as(Version::HTTP_2, method, path, body)
            .await
    }

    async fn tcp_response_as(
        &self,
        version: Version,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> http::Response<Body> {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(format!("https://{HOST}{path}"))
            .version(version);
        if version == Version::HTTP_11 {
            builder = builder.header(header::HOST, HOST);
        }
        for (name, value) in &self.browser_headers(&method, path) {
            builder = builder.header(name, value);
        }
        let mut req = builder.body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnectInfo(self.peer));
        req.extensions_mut().insert(self.server_name());
        if let Some(prefix) = &self.tcp_prefix {
            req.extensions_mut().insert(prefix.clone());
        }
        let earlier = self.tcp_conn.note(&req);
        req.extensions_mut().insert(earlier);
        req.extensions_mut().insert(self.tcp_conn.clone());
        self.app.clone().oneshot(req).await.unwrap()
    }

    fn server_name(&self) -> crate::stack_fp::TlsServerName {
        crate::stack_fp::TlsServerName(self.sni.map(Into::into))
    }

    /// A request this client sends over QUIC, through the h3 dispatcher.
    async fn h3(&self, method: Method, path: &str, body: &[u8]) -> h3_server::Reply {
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(format!("https://{HOST}{path}"))
            .version(Version::HTTP_3);
        for (name, value) in &self.browser_headers(&method, path) {
            builder = builder.header(name, value);
        }
        let mut req = builder.body(()).unwrap();
        req.extensions_mut().insert(self.server_name());
        let earlier = self.quic_conn.note(&req);
        req.extensions_mut().insert(earlier);
        req.extensions_mut().insert(self.quic_conn.clone());
        if let Some(hello) = &self.quic_hello {
            req.extensions_mut().insert(hello.clone());
        }
        if let Some(dcid) = self.quic_dcid {
            req.extensions_mut().insert(dcid);
        }
        if let Some(preface) = &self.preface {
            req.extensions_mut().insert(preface.clone());
        }
        if let Some(rtt) = self.quic_rtt {
            req.extensions_mut().insert(rtt);
        }
        let reply = h3_server::route(&self.state, &req, self.peer, body).await;
        if let Some((token, n, fetch)) = h3_server::delivered_asset(&req, &reply) {
            h3_server::record_delivered_asset(&self.state, &token, n, fetch, self.peer);
        }
        reply
    }

    async fn tiles_over_tcp(&self, tiles: &[u8]) {
        for &n in tiles {
            let (status, _, body) = self
                .tcp(
                    Method::GET,
                    &format!("/h/{}/{n}.bmp", self.token),
                    Vec::new(),
                )
                .await;
            assert_eq!(status, StatusCode::OK);
            assert!(!body.is_empty());
        }
    }

    /// Tiles requested whose bytes are still on the way when the probe
    /// reports: asked for, not delivered.
    async fn tiles_in_flight(&self, tiles: &[u8]) {
        for &n in tiles {
            let path = format!("/h/{}/{n}.bmp", self.token);
            let res = self.tcp_response(Method::GET, &path, Vec::new()).await;
            assert_eq!(res.status(), StatusCode::OK);
        }
    }

    async fn tiles_over_h3(&self, tiles: &[u8]) {
        for &n in tiles {
            let reply = self
                .h3(Method::GET, &format!("/h/{}/{n}.bmp", self.token), &[])
                .await;
            assert_eq!(reply.status, StatusCode::OK);
        }
    }

    /// `POST /me` with the probe's payload; returns the verdict JSON.
    async fn me(&self, version: Version, client: &Value) -> Value {
        self.post(version, "/me", client.to_string().into_bytes())
            .await
    }

    /// `POST /api/fp/observation`; returns the v21 `risk` object.
    async fn observation(&self, version: Version, body: &Value) -> Value {
        let obs = self
            .post(
                version,
                "/api/fp/observation",
                body.to_string().into_bytes(),
            )
            .await;
        obs["risk"].clone()
    }

    async fn post(&self, version: Version, path: &str, body: Vec<u8>) -> Value {
        let (status, bytes) = if version == Version::HTTP_3 {
            let reply = self.h3(Method::POST, path, &body).await;
            (reply.status, reply.body)
        } else {
            let (status, _, bytes) = self.tcp_as(version, Method::POST, path, body).await;
            (status, bytes)
        };
        assert_eq!(
            status,
            StatusCode::OK,
            "{path}: {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap()
    }
}

/// What `botguard-probe.js` POSTs to `/me` for an ordinary desktop Chrome:
/// plugins present, no automation globals, all five tiles decoded, SSD-like
/// FROST timings.
/// The WebGL renderer real Chrome reports for the same RTX 3060: ANGLE over
/// Direct3D 11 on Windows, over the vendor's OpenGL driver on Linux.
fn gpu_renderer(windows: bool) -> &'static str {
    if windows {
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
    } else {
        "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)"
    }
}

/// The probe's font bit on a host of the OS the UA names: one of its fonts
/// renders. Other OSes are not measured.
fn probe_fonts(ua: &str) -> Value {
    if ua.contains("Windows NT") {
        json!({"checked": "windows", "present": true})
    } else if ua.contains("Macintosh") {
        json!({"checked": "mac", "present": true})
    } else {
        json!({"checked": "", "present": false})
    }
}

fn probe_client(visit: &Visit) -> Value {
    let windows = visit.ua.contains("Windows");
    json!({
        "ua": visit.ua,
        "hp_token": visit.token,
        "webrtc": {"supported": true, "gathered": true, "host_candidates": [], "srflx_candidates": [],
                   "local_ips": [], "public_ips": [], "mdns_only": true},
        "js": {"reported": true, "webdriver": false, "headless_hints": [], "languages": ["en-US", "en"],
               "language": "en-US", "plugins": 5, "mime_types": 2, "hardware_concurrency": 8,
               "device_memory": 8, "platform": if windows { "Win32" } else { "Linux x86_64" },
               "ua_data_platform": if windows { "Windows" } else { "Linux" }, "max_touch_points": 0,
               "automation_props": [], "permission_anomaly": false, "pdf_viewer_enabled": true},
        "locale": {"timezone": "Europe/Berlin", "tz_offset_min": 120, "languages": ["en-US", "en"], "locale": "en-US"},
        "storage": {"opfs": true, "sync_access": false, "samples": 64, "read_median_ms": 0.11, "read_p10_ms": 0.05,
                    "read_p90_ms": 0.31, "read_min_ms": 0.04, "read_stdev_ms": 0.08, "storage_class": "ssd"},
        "assets": {"total": 5, "loaded": 4, "failed": 0, "avg_ms": 41.0, "page_hidden": false},
        "media": {"reported": true, "pointer": "fine", "any_pointer": ["fine"], "hover": "hover", "any_hover": true,
                  "touch_events": false, "orientation": "landscape-primary", "gamut": "srgb",
                  "device_width": 1920, "device_height": 1080, "dpr_match": true, "brave": false},
        "webgl": {"reported": true, "vendor": "Google Inc. (NVIDIA)",
                  "renderer": gpu_renderer(windows), "params": "16384|16384|16384|32767x32767|16|16|WebGL GLSL ES 1.0"},
        "webgpu": {"reported": true, "present": true, "adapter": true, "vendor": "nvidia", "fallback": false},
        "fonts": probe_fonts(visit.ua),
        "screen": {"width": 1920, "height": 1080, "avail_width": 1920, "avail_height": 1040, "device_pixel_ratio": 1.0,
                   "color_depth": 24, "inner_width": 1903, "inner_height": 947}
    })
}

/// The v21 observation body the probe builds for the same browser.
fn probe_observation(visit: &Visit) -> Value {
    let windows = visit.ua.contains("Windows");
    json!({
        "consent": {"notice_version": "2026-06-12.2", "security_purpose": true,
                    "analytics_consent": false, "tracking_consent": false},
        "platform": if windows { "Win32" } else { "Linux x86_64" },
        "gpu": gpu_renderer(windows),
        "gl": "16384|16384|16384|32767x32767|16|16|WebGL GLSL ES 1.0", "audio": "48000:2", "touch": "0",
        "ua": visit.ua, "uach": "x86:64:15.0.0:", "uach_platform": if windows { "Windows" } else { "Linux" },
        "intl": "gregory:latn:h23:latn", "timezone": "Europe/Berlin", "languages": "en-US,en",
        "capabilities": "111", "screen": "1920x1080", "storage_capability": "111",
        "webgl": "16384|16384|16384|32767x32767|16|16|WebGL GLSL ES 1.0", "webgpu": "1",
        "webgpu_vendor": "nvidia", "canvas": "",
        "audio_context": "48000:2", "media_codecs": "110101", "media_codecs_worker": "110101",
        "fonts": probe_fonts(visit.ua),
        "wasm": "1", "webrtc_public_ips": [], "webrtc_srflx": [], "webdriver": false,
        "automation": false, "permission_anomaly": false, "session_present": false,
        "webauthn_registered": false, "webauthn_available": false, "platform_attestation_type": null,
        "hp_token": visit.token
    })
}

fn patch(mut base: Value, overlay: Value) -> Value {
    fn merge(a: &mut Value, b: Value) {
        match (a, b) {
            (Value::Object(a), Value::Object(b)) => {
                for (k, v) in b {
                    merge(a.entry(k).or_insert(Value::Null), v);
                }
            }
            (a, b) => *a = b,
        }
    }
    merge(&mut base, overlay);
    base
}

fn codes(signals: &Value) -> Vec<String> {
    signals
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["code"].as_str().unwrap().to_owned())
        .collect()
}

/// Codes the UI shows as findings: everything except `none` and `coverage`.
fn findings(signals: &Value) -> Vec<String> {
    signals
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["code"] != "none" && s["category"] != "coverage")
        .map(|s| s["code"].as_str().unwrap().to_owned())
        .collect()
}

/// The verdict's signal with this code.
fn signal<'a>(verdict: &'a Value, code: &str) -> &'a Value {
    verdict["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["code"] == code)
        .unwrap_or_else(|| panic!("no {code} in {}", verdict["signals"]))
}

fn assert_documented(signals: &Value) {
    let openapi = include_str!("../static-web/openapi.json");
    for s in signals.as_array().unwrap() {
        let code = s["code"].as_str().unwrap();
        assert_ne!(
            code, "unclassified",
            "finding has no stable code: {}",
            s["message"]
        );
        assert!(
            openapi.contains(&format!("`{code}`")),
            "openapi.json misses code {code}"
        );
    }
}

/// Real-world SYN option layouts the passive classifier is built around.
#[derive(Clone, Copy)]
enum Stack {
    /// Windows 10/11: TTL 128, MSS, NOP, WS 8, NOP, NOP, SACK-permitted.
    Windows { window: u16, mss: u16 },
    /// Linux: TTL 64, MSS, SACK-permitted, timestamps, NOP, WS 7.
    Linux { window: u16, mss: u16 },
    /// macOS/iOS: TTL 64, window 65535, MSS, NOP, WS 6, NOP, NOP,
    /// timestamps, SACK-permitted, EOL (the zero padding).
    Darwin,
    /// A raw-socket scanner (nmap `-sS`): TTL 64, MSS 1460 alone.
    MssOnly { window: u16 },
}

/// What a replayed handshake's IP layer carries beyond the base header.
#[derive(Clone, Copy)]
enum IpExtra {
    None,
    /// IPv4 header options, a multiple of four bytes; IPv4 peers.
    V4Options(&'static [u8]),
    /// A Destination Options header (one PadN) ahead of TCP; IPv6 peers.
    V6DestOpts,
    /// The SYN in two IP fragments, the ACK whole.
    Fragmented,
}

/// Replay a client's TCP handshake to the server: the SYN, then the
/// handshake-completing ACK `rtt_us` later, as the sniffer would capture them.
fn replay_handshake(state: &AppState, client: SocketAddr, stack: Stack, rtt_us: u64) {
    replay_handshake_ip(state, client, stack, rtt_us, IpExtra::None);
}

/// A replayed SYN's IP TTL, window and TCP options for `stack`.
fn syn_layout(stack: Stack) -> (u8, u16, Vec<TcpOptionElement>) {
    match stack {
        Stack::Windows { window, mss } => (
            116, // 128 minus 12 hops
            window,
            vec![
                TcpOptionElement::MaximumSegmentSize(mss),
                TcpOptionElement::Noop,
                TcpOptionElement::WindowScale(8),
                TcpOptionElement::Noop,
                TcpOptionElement::Noop,
                TcpOptionElement::SelectiveAcknowledgementPermitted,
            ],
        ),
        Stack::Linux { window, mss } => (
            52, // 64 minus 12 hops
            window,
            vec![
                TcpOptionElement::MaximumSegmentSize(mss),
                TcpOptionElement::SelectiveAcknowledgementPermitted,
                TcpOptionElement::Timestamp(3_000_000_000, 0),
                TcpOptionElement::Noop,
                TcpOptionElement::WindowScale(7),
            ],
        ),
        Stack::Darwin => (
            52,
            65535,
            vec![
                TcpOptionElement::MaximumSegmentSize(1460),
                TcpOptionElement::Noop,
                TcpOptionElement::WindowScale(6),
                TcpOptionElement::Noop,
                TcpOptionElement::Noop,
                TcpOptionElement::Timestamp(3_000_000_000, 0),
                TcpOptionElement::SelectiveAcknowledgementPermitted,
            ],
        ),
        Stack::MssOnly { window } => (52, window, vec![TcpOptionElement::MaximumSegmentSize(1460)]),
    }
}

/// A lone SYN of `stack` with sequence number `isn` from IPv4 `client`, as a
/// raw socket beside the kernel's connection sends it.
fn replay_syn(state: &AppState, client: SocketAddr, stack: Stack, isn: u32) {
    let IpAddr::V4(src) = client.ip() else {
        unreachable!()
    };
    let (ttl, window, options) = syn_layout(stack);
    let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(src.octets(), SERVER_IP.octets(), ttl)
        .tcp(client.port(), 443, isn, window)
        .syn()
        .options(&options)
        .unwrap();
    let mut frame = Vec::with_capacity(b.size(0));
    b.write(&mut frame, &[]).unwrap();
    state.fp.ingest_ethernet(&frame, crate::behavior::now_us());
}

/// [`replay_handshake`] with `extra` in both packets' IP layer.
fn replay_handshake_ip(
    state: &AppState,
    client: SocketAddr,
    stack: Stack,
    rtt_us: u64,
    extra: IpExtra,
) {
    replay_handshake_full(state, client, stack, rtt_us, extra, 24, None);
}

/// [`replay_handshake`] whose ACK carries a TSval `ack_ticks` past the SYN's
/// (24 elsewhere): the clock reads `ack_ticks` per `rtt_us`.
fn replay_handshake_ticks(
    state: &AppState,
    client: SocketAddr,
    stack: Stack,
    rtt_us: u64,
    ack_ticks: u32,
) {
    replay_handshake_full(state, client, stack, rtt_us, IpExtra::None, ack_ticks, None);
}

/// [`replay_handshake`] from a peer `hops` network hops away (12 elsewhere).
fn replay_handshake_hops(
    state: &AppState,
    client: SocketAddr,
    stack: Stack,
    rtt_us: u64,
    hops: u8,
) {
    let (ttl, _, _) = syn_layout(stack);
    let ttl = ttl + 12 - hops;
    replay_handshake_full(state, client, stack, rtt_us, IpExtra::None, 24, Some(ttl));
}

fn replay_handshake_full(
    state: &AppState,
    client: SocketAddr,
    stack: Stack,
    rtt_us: u64,
    extra: IpExtra,
    ack_ticks: u32,
    ttl: Option<u8>,
) {
    let (layout_ttl, window, options) = syn_layout(stack);
    let ttl = ttl.unwrap_or(layout_ttl);
    let frame = |syn: bool, opts: &[TcpOptionElement]| {
        let eth = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let ip = match (client.ip(), extra) {
            (IpAddr::V4(src), IpExtra::None | IpExtra::Fragmented) => {
                eth.ipv4(src.octets(), SERVER_IP.octets(), ttl)
            }
            (IpAddr::V6(src), IpExtra::None | IpExtra::Fragmented) => {
                eth.ipv6(src.octets(), SERVER_IP6.octets(), ttl)
            }
            (IpAddr::V4(src), IpExtra::V4Options(options)) => eth.ip(IpHeaders::Ipv4(
                Ipv4Header {
                    source: src.octets(),
                    destination: SERVER_IP.octets(),
                    time_to_live: ttl,
                    options: options.try_into().unwrap(),
                    ..Default::default()
                },
                Default::default(),
            )),
            (IpAddr::V6(src), IpExtra::V6DestOpts) => eth.ip(IpHeaders::Ipv6(
                Ipv6Header {
                    hop_limit: ttl,
                    source: src.octets(),
                    destination: SERVER_IP6.octets(),
                    ..Default::default()
                },
                Ipv6Extensions {
                    destination_options: Some(
                        Ipv6RawExtHeader::new_raw(IpNumber::TCP, &[1, 4, 0, 0, 0, 0]).unwrap(),
                    ),
                    ..Default::default()
                },
            )),
            _ => panic!("IP extra of the other IP version"),
        };
        // The ACK carries the SYN's sequence number plus one.
        let tcp = ip.tcp(client.port(), 443, if syn { 1_000 } else { 1_001 }, window);
        let tcp = if syn { tcp.syn() } else { tcp.ack(2_000) };
        let tcp = tcp.options(opts).unwrap();
        let mut out = Vec::with_capacity(tcp.size(0));
        tcp.write(&mut out, &[]).unwrap();
        out
    };
    let t0 = crate::behavior::now_us();
    let syn = frame(true, &options);
    if matches!(extra, IpExtra::Fragmented) {
        for piece in ip_fragments(&syn, client.port()) {
            state.fp.ingest_ethernet(&piece, t0);
        }
    } else {
        state.fp.ingest_ethernet(&syn, t0);
    }
    let ack_opts: Vec<_> = options
        .iter()
        .filter_map(|o| match o {
            TcpOptionElement::Timestamp(..) => {
                Some(TcpOptionElement::Timestamp(3_000_000_000 + ack_ticks, 1))
            }
            _ => None,
        })
        .collect();
    state
        .fp
        .ingest_ethernet(&frame(false, &ack_opts), t0 + rtt_us);
}

/// `frame` (Ethernet, IP, TCP) as two IP fragments with ID `id`: the TCP
/// segment cut after 8 bytes over IPv4 and after 24 over IPv6, whose first
/// fragment must hold the TCP header. The IPv6 Fragment header is encoded by
/// hand (RFC 8200).
fn ip_fragments(frame: &[u8], id: u16) -> Vec<Vec<u8>> {
    let (eth, ip) = frame.split_at(14);
    let pieces = |cut: usize, seg_len: usize| [(0, cut, true), (cut, seg_len - cut, false)];
    if eth[12..14] == [0x08, 0x00] {
        let header = Ipv4HeaderSlice::from_slice(ip).unwrap().to_header();
        let seg = &ip[header.header_len()..];
        pieces(8, seg.len())
            .iter()
            .map(|&(off, len, more)| {
                let mut h = header.clone();
                h.total_len = (h.header_len() + len) as u16;
                h.identification = id;
                h.dont_fragment = false;
                h.more_fragments = more;
                h.fragment_offset = IpFragOffset::try_new((off / 8) as u16).unwrap();
                h.header_checksum = h.calc_header_checksum();
                [eth, &h.to_bytes(), &seg[off..off + len]].concat()
            })
            .collect()
    } else {
        let seg = &ip[40..];
        pieces(24, seg.len())
            .iter()
            .map(|&(off, len, more)| {
                let mut base = ip[..40].to_vec();
                base[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
                base[6] = 44;
                let raw = ((off / 8) << 3) as u16 | u16::from(more);
                let fragment = [[6, 0], raw.to_be_bytes(), [0, 0], id.to_be_bytes()].concat();
                [eth, &base, &fragment, &seg[off..off + len]].concat()
            })
            .collect()
    }
}

const WINDOWS_CLASSIC: Stack = Stack::Windows {
    window: 65535,
    mss: 1460,
};
/// Current Linux opens with window 64240, older kernels and Android with 65535.
const LINUX_CURRENT: Stack = Stack::Linux {
    window: 64240,
    mss: 1460,
};
const LINUX_CLASSIC: Stack = Stack::Linux {
    window: 65535,
    mss: 1460,
};

// ---------------------------------------------------------------------------
// HTTP/3 expectation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn chrome_that_stays_on_http2_is_flagged_by_both_scorers_as_a_soft_signal() {
    let state = AppState::for_tests();
    let peer = peer(10, 50_010);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_tcp(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["protocol"], "h2");
    assert_eq!(me["client_seen"], true);
    assert_eq!(findings(&me["signals"]), ["protocol.http3"]);
    // Weak on purpose: UDP/443 is blocked on some networks. It says something
    // about the path, not about a bot: anonymity, not the verdict score.
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(1), Some("clean"))
    );
    assert_eq!(me["anonymity"], 8);
    assert_eq!(me["anonymity_flags"], json!(["no QUIC"]));
    assert_eq!(me["signals"][0]["axis"], "anonymity");

    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!(findings(&risk["signals"]), ["protocol.http3"]);
    assert_eq!(
        (risk["bot_score"].as_u64(), risk["final_action"].as_str()),
        (Some(0), Some("allow"))
    );
    assert_eq!(risk["anonymity"], 8);
    assert_eq!(risk["signals"][0]["category"], "protocol");
    assert_documented(&me["signals"]);
    assert_documented(&risk["signals"]);
}

#[tokio::test]
async fn page_load_whose_tiles_came_over_quic_is_not_flagged_on_tcp() {
    // Chrome raced QUIC for the subresources but kept /me on the pooled h2
    // connection: it demonstrably speaks h3.
    let state = AppState::for_tests();
    let peer = peer(11, 50_011);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(
        me["server"]["honeypot_loaded"],
        visit.required_tiles().len()
    );
    assert_eq!(me["server"]["css_pointer"], "fine");
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
}

#[tokio::test]
async fn another_page_load_behind_the_same_nat_cannot_clear_the_signal() {
    let state = AppState::for_tests();
    let ip = peer(12, 0).ip();
    let quic_neighbour = Visit::start(&state, SocketAddr::new(ip, 50_120), CHROME_WINDOWS).await;
    quic_neighbour
        .tiles_over_h3(&quic_neighbour.browser_tiles())
        .await;

    let tcp_only = Visit::start(&state, SocketAddr::new(ip, 50_121), CHROME_WINDOWS).await;
    tcp_only.tiles_over_tcp(&tcp_only.browser_tiles()).await;
    let me = tcp_only.me(Version::HTTP_2, &probe_client(&tcp_only)).await;
    assert!(
        codes(&me["signals"]).contains(&"protocol.http3".to_owned()),
        "{}",
        me["signals"]
    );
}

#[tokio::test]
async fn probe_over_http3_reports_h3_and_only_a_coverage_note() {
    // Full Chrome and the headless shell: their hellos are shuffled.
    for (n, hello) in ["chrome155_full", "chrome155_headless_shell"]
        .into_iter()
        .enumerate()
    {
        let state = AppState::for_tests();
        let port = 50_013 + n as u16;
        let mut visit = Visit::start(&state, peer(13, port), CHROME_WINDOWS).await;
        visit.quic_hello = Some(tapped(hello));
        visit.tiles_over_h3(&visit.browser_tiles()).await;

        let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
        assert_eq!(me["protocol"], "h3");
        assert!(
            findings(&me["signals"]).is_empty(),
            "{hello}: {}",
            me["signals"]
        );
        // QUIC has no SYN to fingerprint: recorded, but as coverage, not risk.
        assert_eq!(codes(&me["signals"]), ["coverage.os_fingerprint_missing"]);
        assert_eq!(me["signals"][0]["category"], "coverage");
        assert_eq!(me["action"], "clean");
        // The connection's own ClientHello, read by the listener's tap.
        assert!(me["server"]["ja4"].as_str().unwrap().starts_with("q13d031"));
        assert_eq!(me["server"]["ja4_exact"], true);
        assert_eq!(me["server"]["quic_tp"], "g1v1r1");
        assert_eq!(me["server"]["quic_stack"], Value::Null, "{hello}");

        let risk = visit
            .observation(Version::HTTP_3, &probe_observation(&visit))
            .await;
        assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
        assert_eq!(risk["final_action"], "allow");
    }
}

fn tapped(name: &str) -> std::sync::Arc<crate::quic_hello::QuicHello> {
    crate::quic_hello::tests::tapped(name)
}

#[tokio::test]
async fn another_quic_stack_under_a_chrome_ua_is_a_stack_finding() {
    let state = AppState::for_tests();
    // curl --http3 (OpenSSL 3.5 QUIC) wearing Chrome's User-Agent and headers.
    let mut visit = Visit::start(&state, peer(15, 50_015), CHROME_WINDOWS).await;
    visit.quic_hello = Some(tapped("curl8.14_openssl3.5"));
    visit.tiles_over_h3(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        signal(&me, "protocol.quic_fingerprint")["axis"],
        "automation"
    );
    assert_eq!(me["score"], 30);
    assert_eq!(me["server"]["quic_tp"], "g0v0r0");
    assert_documented(&me["signals"]);

    // The same stack under a page that rendered and a worker that agreed is a
    // proxy's QUIC between the browser and the server.
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 1);
    assert_documented(&me["signals"]);

    // Alone on the first GET it never decides anything.
    let reply = visit.h3(Method::GET, "/me", &[]).await;
    let me: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(findings(&me["signals"]), ["protocol.quic_fingerprint"]);
    assert_eq!(me["action"], "observe");
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_quic_hello_without_alps_under_a_chrome_ua_is_a_stack_finding() {
    let state = AppState::for_tests();
    // Firefox 158 (neqo) wearing Chrome's User-Agent: its transport parameters
    // pass `quic_mismatch` and its extensions are shuffled, but quiche would
    // have sent ALPS.
    let mut visit = Visit::start(&state, peer(97, 50_970), CHROME_WINDOWS).await;
    visit.quic_hello = Some(tapped("firefox158"));
    visit.tiles_over_h3(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        me["signals"]
    );
    assert!(
        signal(&me, "protocol.quic_fingerprint")["message"]
            .as_str()
            .unwrap()
            .contains("it offers h3 without ALPS"),
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 30);
    assert_eq!(me["server"]["quic_tp"], "g1v1r1");
    assert_eq!(me["server"]["tls_marks"].as_u64().unwrap() & 0b11, 0);
    assert_documented(&me["signals"]);

    // Chrome's own hellos carry it under either codepoint (113: 0x4469).
    for (n, hello) in ["chrome113_full", "chrome155_full"].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(97, 50_971 + n as u16), CHROME_WINDOWS).await;
        visit.quic_hello = Some(tapped(hello));
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
        assert!(
            findings(&me["signals"]).is_empty(),
            "{hello}: {}",
            me["signals"]
        );
        assert_eq!(me["server"]["quic_stack"], Value::Null, "{hello}");
    }
}

#[tokio::test]
async fn curl_cffi_s_chrome_quic_template_is_challenged_on_the_first_get() {
    let state = AppState::for_tests();
    // curl_cffi 0.16.3 chrome150 over HTTP/3: Chrome's JA4q, transport
    // parameters and preface, its extensions sorted. The harness has no macOS
    // client hints, so Chrome/145 on Windows stands in for its UA.
    let mut visit = Visit::start(&state, peer(96, 50_960), CHROME_WINDOWS).await;
    visit.quic_hello = Some(tapped("curlcffi0163_chrome150"));
    visit.sec_fetch = SecFetch::Navigation;

    let reply = visit.h3(Method::GET, "/me", &[]).await;
    let me: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_fingerprint", "protocol.fetch_metadata"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(55), Some("challenge"))
    );
    assert_eq!(me["server"]["ja4"], "q13d0311h3_55b375c5d22e_653d80c3fe9d");
    assert_eq!(me["server"]["ja4_exact"], true);
    assert_eq!(me["server"]["quic_tp"], "g1v1r1");
    assert_eq!(me["server"]["quic_stack"][0], 45);
    assert_documented(&me["signals"]);

    // A page that ran the probe over the same QUIC stack: the template alone.
    visit.sec_fetch = SecFetch::Browser;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(45), Some("observe"))
    );
    assert_documented(&me["signals"]);

    // Rendered, with an agreeing worker: a proxy's QUIC stack.
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 1);
    assert_documented(&me["signals"]);
}

fn preface(name: &str) -> crate::h3_tap::H3Tap {
    crate::h3_tap::tests::captured(name)
}

#[tokio::test]
async fn another_http3_stack_under_a_chrome_ua_is_a_stack_finding() {
    let state = AppState::for_tests();
    // quinn's h3 client wearing Chrome's User-Agent and headers.
    let mut visit = Visit::start(&state, peer(18, 50_018), CHROME_WINDOWS).await;
    visit.preface = Some(preface("quinn0.11"));
    visit.tiles_over_h3(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.h3_fingerprint"],
        "{}",
        me["signals"]
    );
    assert_eq!(signal(&me, "protocol.h3_fingerprint")["axis"], "automation");
    assert_eq!(me["score"], 25);
    assert_eq!(me["server"]["h3"]["pseudo"], "m,s,a,p");
    assert_documented(&me["signals"]);

    // Under a page that rendered and a worker that agreed: a proxy's stack.
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 1);
    assert_documented(&me["signals"]);

    // The interim GET /me never judges it, so it cannot contradict the POST.
    let reply = visit.h3(Method::GET, "/me", &[]).await;
    let me: Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(
        !codes(&me["signals"]).contains(&"protocol.h3_fingerprint".to_owned()),
        "{}",
        me["signals"]
    );
    assert_eq!(me["server"]["h3"], Value::Null);

    // Chrome's own preface.
    let mut chrome = Visit::start(&state, peer(19, 50_019), CHROME_WINDOWS).await;
    chrome.preface = Some(preface("chrome155_full"));
    chrome.tiles_over_h3(&chrome.browser_tiles()).await;
    let me = chrome.me(Version::HTTP_3, &probe_client(&chrome)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(me["server"]["h3"]["pseudo"], "m,a,s,p");
}

#[tokio::test]
async fn quic_parameters_and_http3_preface_are_one_finding() {
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(20, 50_020), CHROME_WINDOWS).await;
    visit.quic_hello = Some(tapped("quinn0.11")); // 30
    visit.preface = Some(preface("quinn0.11")); // 25
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.h3_fingerprint"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 30);
    let reason = signal(&me, "protocol.h3_fingerprint")["message"]
        .as_str()
        .unwrap();
    assert!(
        reason.starts_with("QUIC transport parameters are not Chromium's"),
        "{reason}"
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_cgnat_neighbours_quic_initial_is_not_this_visitors() {
    let state = AppState::for_tests();
    let hello = tapped("chrome155_full");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = |port: u16, dcid: &[u8], ja4: &str| {
        let fixture = crate::quic_hello::tests::fixture_hello("chrome155_full");
        state.fp.record_ja4(
            Some(dcid),
            peer(16, 0).ip(),
            port,
            now,
            ja4.to_owned(),
            None,
            crate::tls_fp::parse_handshake_clienthello(&fixture).unwrap(),
            Some(crate::quic_fp::QUIC_V1),
            Some(false),
            Some(false),
        );
    };
    // Another client behind the same address sent a malformed Initial.
    record(41_000, &[1; 8], "q13d0310h3_55b375c5d22e_000000000000");
    let mut visit = Visit::start(&state, peer(16, 50_016), CHROME_WINDOWS).await;
    visit.quic_hello = Some(hello.clone());
    visit.quic_dcid = Some(h3_server::OrigDstCid(quinn::ConnectionId::new(&[2; 8])));
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(me["server"]["quic_initial_valid"], Value::Null);
    assert_eq!(me["server"]["ja4"], hello.ja4q.as_str());

    // This connection's own capture: the sniffer saw the same hello.
    record(50_016, &[2; 8], &hello.ja4q);
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_initial"],
        "{}",
        me["signals"]
    );
    assert_eq!(signal(&me, "protocol.quic_initial")["axis"], "automation");
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_first_initial_numbered_zero_under_a_chrome_ua_is_a_quic_part() {
    let state = AppState::for_tests();
    // Chrome's own hello on a stack that numbers its first packet 0: a
    // client copying Chrome's hello whole, its order shuffled.
    let hello = tapped("chrome155_full");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = |port: u16, dcid: &[u8]| {
        let fixture = crate::quic_hello::tests::fixture_hello("chrome155_full");
        state.fp.record_ja4(
            Some(dcid),
            peer(19, 0).ip(),
            port,
            now,
            hello.ja4q.clone(),
            None,
            crate::tls_fp::parse_handshake_clienthello(&fixture).unwrap(),
            Some(crate::quic_fp::QUIC_V1),
            Some(true),
            Some(true),
        );
    };
    // Another client behind the same address: its record is not this one's.
    record(41_000, &[1; 8]);
    let mut visit = Visit::start(&state, peer(19, 50_019), CHROME_WINDOWS).await;
    visit.quic_hello = Some(hello.clone());
    visit.quic_dcid = Some(h3_server::OrigDstCid(quinn::ConnectionId::new(&[2; 8])));
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(me["server"]["quic_pn_zero"], Value::Null);
    // v21 judges the same bit of the same record (no worker: no collapse).
    let observation = patch(
        probe_observation(&visit),
        json!({"media_codecs_worker": ""}),
    );
    let risk = visit.observation(Version::HTTP_3, &observation).await;
    assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);

    // This connection's own first flight.
    record(50_019, &[2; 8]);
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        me["signals"]
    );
    assert!(
        signal(&me, "protocol.quic_fingerprint")["message"]
            .as_str()
            .unwrap()
            .starts_with("QUIC first Initial packet is numbered 0"),
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(30), Some("observe"))
    );
    assert_eq!(me["server"]["quic_pn_zero"], true);
    assert_eq!(me["server"]["quic_stack"][0], 30);
    assert_documented(&me["signals"]);
    let risk = visit.observation(Version::HTTP_3, &observation).await;
    assert_eq!(
        findings(&risk["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        risk["signals"]
    );
    assert_eq!(
        signal(&risk, "protocol.quic_fingerprint")["message"],
        signal(&me, "protocol.quic_fingerprint")["message"]
    );
    assert_eq!(risk["protocol_mismatch_score"], 30);

    // Rendered, with an agreeing worker: a proxy's QUIC stack.
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn v21_judges_the_listeners_quic_hello_and_hashes_the_sniffers() {
    // The QUIC hello the h3 listener read from this connection is judged as on
    // `/me`; the protocol group keeps hashing the sniffer's record, which this
    // visit has none of.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(17, 50_017), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    // A worker that never answered: no page the collapse could read.
    let body = patch(
        probe_observation(&visit),
        json!({"media_codecs_worker": ""}),
    )
    .to_string()
    .into_bytes();
    let without = visit
        .post(Version::HTTP_3, "/api/fp/observation", body.clone())
        .await;
    assert!(
        findings(&without["risk"]["signals"]).is_empty(),
        "{}",
        without["risk"]["signals"]
    );
    visit.quic_hello = Some(tapped("curl8.14_openssl3.5"));
    let with = visit
        .post(Version::HTTP_3, "/api/fp/observation", body)
        .await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    let risk = &with["risk"];
    assert_eq!(
        findings(&risk["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        risk["signals"]
    );
    assert_eq!(
        signal(risk, "protocol.quic_fingerprint")["message"],
        signal(&me, "protocol.quic_fingerprint")["message"]
    );
    assert_eq!(
        (
            risk["protocol_mismatch_score"].as_u64(),
            me["score"].as_u64()
        ),
        (Some(30), Some(30))
    );
    assert_eq!(with["protocol_fp"]["hash"], without["protocol_fp"]["hash"]);
    assert_documented(&risk["signals"]);
}

#[tokio::test]
async fn v21_judges_the_accepted_hello_the_sniffer_missed() {
    // Key shares out of order in the hello the listener read, with no
    // sniffer record beside it.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(18, 50_018), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let mut hello = std::sync::Arc::into_inner(tapped("chrome155_full")).unwrap();
    hello.semantic_issues |= crate::tls_fp::ISSUE_KEY_SHARE_ORDER;
    visit.quic_hello = Some(std::sync::Arc::new(hello));
    let observation = patch(
        probe_observation(&visit),
        json!({"media_codecs_worker": ""}),
    );
    let risk = visit.observation(Version::HTTP_3, &observation).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(findings(&risk["signals"]), findings(&me["signals"]));
    assert!(!findings(&me["signals"]).is_empty());
    assert_eq!(risk["protocol_mismatch_score"], me["score"], "{risk}");
}

#[tokio::test]
async fn non_browser_agents_are_not_expected_to_speak_http3() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(14, 50_014), CURL).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    let found = findings(&me["signals"]);
    assert!(!found.contains(&"protocol.http3".to_owned()), "{found:?}");
    // No tiles fetched, yet no honeypot finding: only browsers render the page.
    assert!(
        !found.contains(&"behavior.asset_honeypot".to_owned()),
        "{found:?}"
    );
    assert!(
        found.contains(&"browser.non_browser_ua".to_owned()),
        "{found:?}"
    );
}

// ---------------------------------------------------------------------------
// Honeypot tiles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn honeypot_score_follows_how_many_required_tiles_this_page_load_fetched() {
    let mut scores = Vec::new();
    for (i, share) in ["all", "one", "none"].into_iter().enumerate() {
        let state = AppState::for_tests();
        let peer = peer(20 + i as u8, 50_020);
        let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
        let required = visit.required_tiles();
        let fetched = match share {
            "all" => required.len(),
            "one" => 1,
            _ => 0,
        };
        // QUIC tiles, so the HTTP/3 expectation is met and only tiles vary.
        visit.tiles_over_h3(&required[..fetched]).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(me["server"]["honeypot_loaded"], fetched);
        assert_eq!(me["server"]["honeypot_total"], required.len());
        let found = findings(&me["signals"]);
        assert_eq!(
            found.contains(&"behavior.asset_honeypot".to_owned()),
            fetched < required.len(),
            "{found:?}"
        );
        scores.push(me["score"].as_u64().unwrap());
    }
    // All → the clean floor of 1; some → +6; none → +15 (server-verified: a
    // scraper, or images turned off). Never showing QUIC is anonymity, not part
    // of this score.
    assert_eq!(scores, [1, 6, 15]);
}

#[tokio::test]
async fn a_forged_page_token_cannot_opt_out_of_the_image_check() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(24, 50_024), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await; // QUIC seen; only the token is wrong
    let forged = patch(
        probe_client(&visit),
        json!({"hp_token": "ffffffffffffffffffffffffffffffff"}),
    );
    let me = visit.me(Version::HTTP_2, &forged).await;
    assert_eq!(me["server"]["honeypot_loaded"], 0);
    assert!(
        findings(&me["signals"]).contains(&"behavior.asset_honeypot".to_owned()),
        "{}",
        me["signals"]
    );
}

#[tokio::test]
async fn a_page_token_has_a_verdict_budget_and_expired_live_updates_are_refused() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(22, 50_022), CHROME_WINDOWS).await;
    let client = probe_client(&visit);
    for _ in 0..crate::honeypot::MAX_POSTS_PER_TOKEN {
        visit.me(Version::HTTP_2, &client).await;
    }
    let body = client.to_string().into_bytes();
    let (status, _, _) = visit.tcp(Method::POST, "/me", body.clone()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        visit.h3(Method::POST, "/me", &body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // A live update whose token is gone gets no verdict, rather than being
    // scored as a page none of whose images arrived.
    let fresh = Visit::start(&state, peer(21, 50_021), CHROME_WINDOWS).await;
    let expired = patch(
        probe_client(&fresh),
        json!({"live": true, "hp_token": "ffffffffffffffffffffffffffffffff"}),
    )
    .to_string()
    .into_bytes();
    let (status, _, _) = fresh.tcp(Method::POST, "/me", expired.clone()).await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        fresh.h3(Method::POST, "/me", &expired).await.status,
        StatusCode::GONE
    );
}

#[tokio::test]
async fn chrome_ua_without_client_hints_and_a_foreign_accept_language_are_overrides() {
    // A Chrome UA set through CDP or an extension: no sec-ch-ua at all (the
    // helper only attaches hints for Windows and Linux UAs).
    const CHROME_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(19, 50_019), CHROME_MAC).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    let found = findings(&me["signals"]);
    assert!(
        found.contains(&"consistency.client_hints".to_owned()),
        "{found:?}"
    );
    assert_documented(&me["signals"]);

    // The header says en-US; the page claims German first.
    let windows = Visit::start(&state, peer(18, 50_018), CHROME_WINDOWS).await;
    windows.tiles_over_h3(&windows.browser_tiles()).await;
    let german = patch(
        probe_client(&windows),
        json!({"js": {"languages": ["de-DE", "de"], "language": "de-DE"}}),
    );
    let me = windows.me(Version::HTTP_2, &german).await;
    let found = findings(&me["signals"]);
    assert!(
        found.contains(&"consistency.accept_language".to_owned()),
        "{found:?}"
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_chrome_ua_without_accept_language_is_one_finding_in_both_scorers() {
    // The headless shell under a Chrome UA override: its language list is
    // empty, so it sends no Accept-Language while the page says en-US.
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(94, 50_940 + n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.accept_language = None;
        let me = visit.me(version, &probe_client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.accept_language_missing"],
            "{version:?}"
        );
        assert_eq!(me["action"], "clean");
        assert_eq!(me["server"]["accept_language_absent"], true);
        assert_documented(&me["signals"]);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.accept_language_missing"],
            "{version:?}"
        );
        assert_documented(&risk["signals"]);
    }

    // `*` names no language either; a header that agrees is nothing.
    for (accept_language, port, expected) in [
        (
            Some("*"),
            50_942,
            vec!["consistency.accept_language_missing"],
        ),
        (Some("en-US"), 50_943, vec![]),
    ] {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(94, port), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.accept_language = accept_language;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(findings(&me["signals"]), expected, "{accept_language:?}");
    }
}

#[tokio::test]
async fn a_legacy_grease_brand_is_one_finding_in_both_scorers() {
    // puppeteer-extra-plugin-stealth's brand list under the Chrome UA: the
    // legacy GREASE form Chromium no longer writes.
    const STEALTH_BRANDS: &str =
        "\"Google Chrome\";v=\"145\", \"Chromium\";v=\"145\", \";Not A Brand\";v=\"99\"";
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(95, 50_950 + n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.sec_ch_ua = Some(STEALTH_BRANDS);
        let me = visit.me(version, &probe_client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.client_hints"],
            "{version:?}"
        );
        assert_eq!(
            signal(&me, "consistency.client_hints")["message"],
            bot_score::GREASE_BRAND_REASON
        );
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(15), Some("clean"))
        );
        assert_documented(&me["signals"]);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.client_hints"],
            "{version:?}"
        );
        assert_eq!(
            signal(&risk, "consistency.client_hints")["message"],
            bot_score::GREASE_BRAND_REASON
        );
        assert_documented(&risk["signals"]);

        // Chromium's own brand list: nothing.
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(95, 50_959 - n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(version, &probe_client(&visit)).await;
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
    }
}

#[tokio::test]
async fn a_fetch_metadata_tuple_set_by_hand_is_one_finding_in_both_scorers() {
    // The probe's tuple copied onto a client's own POSTs: curl_cffi's Chrome
    // profiles keep their navigation Sec-Fetch-User and send no Origin,
    // python-requests sends no Origin.
    let shapes = [
        (true, bot_score::FETCH_USER_OFF_NAVIGATION_REASON),
        (false, bot_score::POST_WITHOUT_ORIGIN_REASON),
    ];
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        for (m, (sec_fetch_user, reason)) in shapes.into_iter().enumerate() {
            let state = AppState::for_tests();
            let port = 50_930 + (2 * n + m) as u16;
            let mut visit = Visit::start(&state, peer(93, port), CHROME_WINDOWS).await;
            visit.tiles_over_h3(&visit.browser_tiles()).await;
            visit.sends_sec_fetch_user = sec_fetch_user;
            visit.sends_origin = false;

            let me = visit.me(version, &probe_client(&visit)).await;
            assert_eq!(findings(&me["signals"]), ["protocol.fetch_metadata"]);
            assert_eq!(signal(&me, "protocol.fetch_metadata")["message"], reason);
            assert_eq!(
                (me["score"].as_u64(), me["action"].as_str()),
                (Some(10), Some("clean"))
            );
            assert_eq!(me["server"]["fetch_metadata_conflict"], reason);
            let risk = visit.observation(version, &probe_observation(&visit)).await;
            assert_eq!(findings(&risk["signals"]), ["protocol.fetch_metadata"]);
            assert_eq!(signal(&risk, "protocol.fetch_metadata")["message"], reason);
            assert_documented(&me["signals"]);
            assert_documented(&risk["signals"]);
        }

        // What Chrome sends: neither scorer finds anything.
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(93, 50_939 - n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(version, &probe_client(&visit)).await;
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        assert_eq!(me["server"]["fetch_metadata_conflict"], Value::Null);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);

        // Firefox with network.http.sendOriginHeader=0 sends the tuple and no
        // Origin: no finding in either scorer.
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(93, 50_936 - n as u16), FIREFOX_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.sends_origin = false;
        let me = visit.me(version, &probe_client(&visit)).await;
        let codes = findings(&me["signals"]);
        assert!(
            !codes.iter().any(|c| c == "protocol.fetch_metadata"),
            "{codes:?}"
        );
        assert_eq!(me["server"]["fetch_metadata_conflict"], Value::Null);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        let codes = findings(&risk["signals"]);
        assert!(
            !codes.iter().any(|c| c == "protocol.fetch_metadata"),
            "{codes:?}"
        );
    }
}

#[tokio::test]
async fn a_navigation_to_me_is_one_finding_in_both_routers() {
    // A navigation's tuple on every request (curl_cffi's Chrome profiles; a
    // person who opens /me sends it on that GET): named for what it is.
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(61, 50_610 + n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.sec_fetch = SecFetch::Navigation;

        let me: Value = if version == Version::HTTP_3 {
            serde_json::from_slice(&visit.h3(Method::GET, "/me", &[]).await.body).unwrap()
        } else {
            let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
            assert_eq!(status, StatusCode::OK);
            serde_json::from_slice(&body).unwrap()
        };
        assert_eq!(
            findings(&me["signals"]),
            ["protocol.fetch_metadata"],
            "{}",
            me["signals"]
        );
        let reason = bot_score::FETCH_METADATA_NAVIGATION_REASON;
        assert_eq!(signal(&me, "protocol.fetch_metadata")["message"], reason);
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(10), Some("clean"))
        );
        assert_eq!(me["server"]["fetch_metadata_missing"], true);
        assert_eq!(me["server"]["fetch_metadata_conflict"], reason);
        assert_documented(&me["signals"]);

        // The same headers on the probe's POSTs: no navigation sends them.
        let reason = bot_score::FETCH_METADATA_NAVIGATION_POST_REASON;
        let me = visit.me(version, &probe_client(&visit)).await;
        assert_eq!(findings(&me["signals"]), ["protocol.fetch_metadata"]);
        assert_eq!(signal(&me, "protocol.fetch_metadata")["message"], reason);
        assert_eq!(me["server"]["fetch_metadata_conflict"], reason);
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(findings(&risk["signals"]), ["protocol.fetch_metadata"]);
        assert_eq!(signal(&risk, "protocol.fetch_metadata")["message"], reason);
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn a_relay_user_who_opens_me_directly_is_challenged_like_curl_cffi() {
    // A person in Windows Chrome behind a relay that opens the TCP connection
    // from Linux (Edge Secure Network, a VM behind NAT, Tor Browser's exit),
    // typing the /me URL: the same facts as curl_cffi's GET over h2 (a Linux
    // SYN under a desktop UA, a navigation's tuple). Accepted false positive;
    // without points for the navigation shape beside the undecided mismatch
    // this would be (50, observe).
    let state = AppState::for_tests();
    let peer = peer(62, 50_620);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let mut visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Navigation;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(60), Some("challenge")),
        "{}",
        me["signals"]
    );
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.os_user_agent", "protocol.fetch_metadata"]
    );
    assert_eq!(
        signal(&me, "consistency.os_user_agent")["message"],
        crate::web_service::OS_MISMATCH_UNDECIDED
    );
    assert_eq!(
        signal(&me, "protocol.fetch_metadata")["message"],
        bot_score::FETCH_METADATA_NAVIGATION_REASON
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_navigation_to_me_right_after_the_page_is_judged_in_shadow() {
    // curl_cffi's sequence (chrome131/142/150 over h2 and h3): `GET /` then
    // `GET /me` on one connection, nothing in between. Logged with 0 points;
    // the verdict is the one a GET /me without the rule gets.
    let shadow = |me: &Value, bit: u8, family: &str| {
        let line = logged_me_verdict();
        assert!(
            line.ends_with(&format!(" shadow=page_then_me:{bit} get=1 ua={family}")),
            "{line}"
        );
        assert!(!line.contains(" seq="), "{line}");
        assert!(me.get("shadow").is_none() && me["server"].get("page_then_me").is_none());
        assert_eq!(findings(&me["signals"]), ["protocol.fetch_metadata"]);
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(10), Some("clean"))
        );
        assert_documented(&me["signals"]);
    };
    let unlogged = || assert_eq!(crate::web_service::LOGGED_ME_VERDICT.take(), None);
    async fn get_me(visit: &Visit) -> Value {
        let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        serde_json::from_slice(&body).unwrap()
    }
    // The visitor loads `/` again on the same connection.
    async fn reload(visit: &mut Visit) {
        let (status, _, body) = visit.tcp(Method::GET, "/", Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        visit.token = page_token(&String::from_utf8(body).unwrap());
    }
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(64, 50_640), CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Navigation;
    shadow(&get_me(&visit).await, 1, "chromium");
    // One judged navigation per page load: a client polling `/me` logs once.
    get_me(&visit).await;
    unlogged();
    // The connection's next page is judged afresh; a decoy on the
    // connection, or a `HEAD` (not judged itself), keeps it apart.
    reload(&mut visit).await;
    visit
        .tiles_over_tcp(&visit.tiles(|r| matches!(r, Role::Eager))[..1])
        .await;
    shadow(&get_me(&visit).await, 0, "chromium");
    reload(&mut visit).await;
    let (status, _, _) = visit.tcp(Method::HEAD, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    unlogged();
    shadow(&get_me(&visit).await, 0, "chromium");

    // Over HTTP/3, the QUIC connection's own page, at `/` or `/index.html`.
    for page in ["/", "/index.html"] {
        let mut quic = Visit::start(&state, peer(64, 50_646), CHROME_WINDOWS).await;
        quic.sec_fetch = SecFetch::Navigation;
        let reply = quic.h3(Method::GET, page, &[]).await;
        assert_eq!(reply.status, StatusCode::OK);
        let me: Value =
            serde_json::from_slice(&quic.h3(Method::GET, "/me", &[]).await.body).unwrap();
        assert_eq!(me["protocol"], "h3");
        shadow(&me, 1, "chromium");
    }

    // A rendering browser's page connection: its decoys, the probe's GET
    // and POST, then the visitor opens /me there.
    let mut browser = Visit::start(&state, peer(64, 50_641), CHROME_WINDOWS).await;
    browser.tiles_over_tcp(&browser.browser_tiles()).await;
    browser.me(Version::HTTP_2, &probe_client(&browser)).await;
    browser.sec_fetch = SecFetch::Navigation;
    shadow(&get_me(&browser).await, 0, "chromium");
    // Firefox 158 over h3: the page over h2, everything else over h3. The
    // page's connection asked for nothing more, its page's record did.
    let mut split = Visit::start(&state, peer(64, 50_645), FIREFOX_WINDOWS).await;
    split.tiles_over_h3(&split.browser_tiles()).await;
    split.sec_fetch = SecFetch::Navigation;
    shadow(&get_me(&split).await, 0, "firefox");
    // ...with its QUIC from another address (dual stack, or a carrier NAT
    // that pairs no TCP and UDP pools): the decoys and the report are
    // recorded nowhere else, the page's record still saw them.
    let mut moved = Visit::start(&state, peer(64, 50_647), FIREFOX_WINDOWS).await;
    let page_peer = moved.peer;
    moved.peer = peer6(64, 50_647);
    moved.tiles_over_h3(&moved.browser_tiles()).await;
    moved.me(Version::HTTP_3, &probe_client(&moved)).await;
    logged_me_verdict();
    moved.peer = page_peer;
    moved.sec_fetch = SecFetch::Navigation;
    shadow(&get_me(&moved).await, 0, "firefox");

    // Not judged, nothing logged: over HTTP/1.1, where a browser spreads
    // the page's subresources over several connections; a page's own
    // `fetch()` of /me; a connection that fetched no page.
    let mut h1 = Visit::start_as(&state, peer(64, 50_642), CHROME_WINDOWS, Version::HTTP_11).await;
    h1.sec_fetch = SecFetch::Navigation;
    let (status, _, _) = h1
        .tcp_as(Version::HTTP_11, Method::GET, "/me", Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK);
    let fetched = Visit::start(&state, peer(64, 50_643), CHROME_WINDOWS).await;
    get_me(&fetched).await;
    let mut fresh = Visit::start(&state, peer(64, 50_644), CHROME_WINDOWS).await;
    fresh.sec_fetch = SecFetch::Navigation;
    fresh.tcp_conn = Default::default();
    get_me(&fresh).await;
    unlogged();
}

#[tokio::test]
async fn fetch_metadata_waits_for_a_ua_that_sends_it() {
    // No Sec-Fetch-* at all (python-requests, Go, curl wearing a browser UA).
    const CHROME_79: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.130 Safari/537.36";
    const FIREFOX_78: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:78.0) Gecko/20100101 Firefox/78.0";
    let reason = bot_score::FETCH_METADATA_MISSING_REASON;
    let mut port = 50_630;
    for version in [Version::HTTP_2, Version::HTTP_3] {
        for (ua, judged) in [
            (CHROME_WINDOWS, true),
            (CHROME_79, false),
            (FIREFOX_78, true),
        ] {
            let state = AppState::for_tests();
            port += 1;
            let mut visit = Visit::start(&state, peer(63, port), ua).await;
            visit.tiles_over_h3(&visit.browser_tiles()).await;
            visit.sec_fetch = SecFetch::Absent;
            if ua == CHROME_79 {
                // Chrome 79 sent no client hints.
                visit.ch_platform = None;
            }
            let me = visit.me(version, &probe_client(&visit)).await;
            let risk = visit.observation(version, &probe_observation(&visit)).await;
            for verdict in [&me, &risk] {
                let found = verdict["signals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|s| s["code"] == "protocol.fetch_metadata")
                    .map(|s| s["message"].as_str().unwrap())
                    .collect::<Vec<_>>();
                let expected: &[&str] = if judged { &[reason] } else { &[] };
                assert_eq!(found, expected, "{ua} {version:?}");
                assert_documented(&verdict["signals"]);
            }
            assert_eq!(me["server"]["fetch_metadata_missing"], true);
            assert_eq!(me["server"]["fetch_metadata_conflict"], Value::Null);
        }
    }
}

#[tokio::test]
async fn live_rescore_of_the_same_page_adds_the_interaction_finding() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(23, 50_023), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let client = probe_client(&visit);
    let first = visit.me(Version::HTTP_2, &client).await;
    assert!(
        findings(&first["signals"]).is_empty(),
        "{}",
        first["signals"]
    );

    // After the verdict the probe saw a script click the page and sent the
    // same measurements again, with the interaction counts.
    let later = patch(
        client,
        json!({"interaction": {"reported": true, "untrusted": 1, "untrusted_types": ["click"],
                               "viewport_height": 947}}),
    );
    let live = visit.me(Version::HTTP_2, &later).await;
    assert_eq!(
        findings(&live["signals"]),
        ["automation.synthetic_input"],
        "{}",
        live["signals"]
    );
    assert!(live["score"].as_u64() > first["score"].as_u64());
    // The page's decoys still count for the re-scored request.
    assert_eq!(
        live["server"]["honeypot_loaded"],
        first["server"]["honeypot_loaded"]
    );
    assert_documented(&live["signals"]);
}

#[tokio::test]
async fn live_rescore_adds_the_devtools_click_finding() {
    for (n, version) in [(61, Version::HTTP_2), (62, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = probe_client(&visit);
        let first = visit.me(version, &client).await;
        assert!(
            findings(&first["signals"]).is_empty(),
            "{version:?}: {}",
            first["signals"]
        );

        // Automation clicked through Input.dispatchMouseEvent: a pressed
        // button with pressure 0, where a mouse reports 0.5.
        let interaction = json!({"reported": true, "devtools_presses": 1, "viewport_height": 947});
        let live = visit
            .me(
                version,
                &patch(client.clone(), json!({"interaction": interaction})),
            )
            .await;
        assert_eq!(
            findings(&live["signals"]),
            ["automation.devtools_input"],
            "{version:?}: {}",
            live["signals"]
        );
        assert_documented(&live["signals"]);

        // A pen seen on the page turns the count off.
        let pen = patch(
            client,
            json!({"interaction": {"reported": true, "devtools_presses": 1, "pressure_pointer": true,
                                   "viewport_height": 947}}),
        );
        let live = visit.me(version, &pen).await;
        assert!(
            findings(&live["signals"]).is_empty(),
            "{version:?}: {}",
            live["signals"]
        );
    }
}

#[tokio::test]
async fn live_rescore_adds_the_consent_click_finding() {
    for (n, version) in [(63, Version::HTTP_2), (64, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = probe_client(&visit);
        let first = visit.me(version, &client).await;
        assert!(
            findings(&first["signals"]).is_empty(),
            "{version:?}: {}",
            first["signals"]
        );

        // The privacy notice dismissed by a pointer that jumped onto its
        // button within 150 ms of the notice painting.
        let interaction = json!({"reported": true, "fast_consent": 1, "viewport_height": 947});
        let live = visit
            .me(
                version,
                &patch(client.clone(), json!({"interaction": interaction})),
            )
            .await;
        assert_eq!(
            findings(&live["signals"]),
            ["automation.instant_click"],
            "{version:?}: {}",
            live["signals"]
        );
        assert_documented(&live["signals"]);
        assert_eq!(live["action"], "clean", "{version:?}: {live}");
    }
}

#[tokio::test]
async fn puppeteers_click_on_the_notice_counts_once_and_is_no_relay() {
    // Puppeteer's default page.click on the privacy notice: pressure 0 and a
    // pointer that jumped onto the button, one press both tells see.
    let click = |visit: &Visit| {
        patch(
            rendered_client(visit),
            json!({"interaction": {"reported": true, "devtools_presses": 1, "fast_consent": 1,
                                   "viewport_height": 947}}),
        )
    };
    let state = AppState::for_tests();
    let p = peer(212, 52_012);
    replay_handshake(&state, p, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, p, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &click(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["automation.devtools_input", "automation.instant_click"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), &me["action"]),
        (Some(20), &json!("clean"))
    );

    // The same click under a Windows UA over a Linux SYN: automation, which
    // no relay explains, so the SYN's OS mismatch stays and the two block.
    let state = AppState::for_tests();
    let p = peer(211, 52_011);
    replay_handshake(&state, p, LINUX_CURRENT, 23_000);
    let visit = Visit::start(&state, p, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        codes(&me["signals"]),
        ["network.tcp_relay"],
        "{}",
        me["signals"]
    );
    let me = visit.me(Version::HTTP_2, &click(&visit)).await;
    let found = codes(&me["signals"]);
    assert!(
        found.contains(&"consistency.os_user_agent".to_owned()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"network.tcp_relay".to_owned()),
        "{found:?}"
    );
    assert_eq!(
        (me["score"].as_u64(), &me["action"]),
        (Some(90), &json!("block")),
        "{found:?}"
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn live_rescore_adds_user_activation_without_input() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(29, 50_029), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let client = probe_client(&visit);
    let first = visit.me(Version::HTTP_2, &client).await;
    assert!(
        findings(&first["signals"]).is_empty(),
        "{}",
        first["signals"]
    );

    // A scraper read the DOM through a user-gesture evaluate; the page went
    // active with no input event and sent the change at once.
    let later = patch(
        client,
        json!({"interaction": {"reported": true, "activation_no_input": true,
                               "viewport_height": 947}}),
    );
    let live = visit.me(Version::HTTP_2, &later).await;
    assert_eq!(
        findings(&live["signals"]),
        ["automation.activation_no_input"],
        "{}",
        live["signals"]
    );
    assert!(live["score"].as_u64() > first["score"].as_u64());
    assert_eq!(live["action"], first["action"], "not decisive alone");
    assert_documented(&live["signals"]);
}

#[tokio::test]
async fn nodrivers_click_marker_is_automation_no_relay_explains() {
    // nodriver's element click: its red dot, then a script click.
    let click = |visit: &Visit| {
        patch(
            rendered_client(visit),
            json!({"interaction": {"reported": true, "driver_marker": true, "untrusted": 1,
                                   "untrusted_types": ["click"], "viewport_height": 947}}),
        )
    };
    let state = AppState::for_tests();
    let p = peer(214, 52_014);
    replay_handshake(&state, p, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, p, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &click(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["automation.synthetic_input", "automation.driver_marker"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), &me["action"]),
        (Some(35), &json!("observe"))
    );
    assert_documented(&me["signals"]);

    // zendriver's mouse click on an element that stays: the marker is all there
    // is, and alone it stays clean, as ChromeDriver's globals do.
    let state = AppState::for_tests();
    let p = peer(215, 52_015);
    replay_handshake(&state, p, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, p, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let marker = patch(
        rendered_client(&visit),
        json!({"interaction": {"reported": true, "driver_marker": true, "viewport_height": 947}}),
    );
    let me = visit.me(Version::HTTP_2, &marker).await;
    assert_eq!(
        findings(&me["signals"]),
        ["automation.driver_marker"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), &me["action"]),
        (Some(25), &json!("clean"))
    );

    // Under a Windows UA over a Linux SYN: no relay draws the marker, so the
    // SYN's OS mismatch stays.
    let state = AppState::for_tests();
    let p = peer(213, 52_013);
    replay_handshake(&state, p, LINUX_CURRENT, 23_000);
    let visit = Visit::start(&state, p, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        codes(&me["signals"]),
        ["network.tcp_relay"],
        "{}",
        me["signals"]
    );
    let me = visit.me(Version::HTTP_2, &click(&visit)).await;
    let found = codes(&me["signals"]);
    assert!(
        found.contains(&"consistency.os_user_agent".to_owned()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"network.tcp_relay".to_owned()),
        "{found:?}"
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn webrtc_leaving_from_another_network_is_a_server_verified_leak() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(17, 50_017), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    // The TURN endpoint saw this page's authenticated Allocate from elsewhere.
    state
        .honeypot
        .record_udp_egress(&visit.token, "81.2.69.160".parse().unwrap());
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.udp_egress"],
        "{}",
        me["signals"]
    );
    let leak = me["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["code"] == "network.udp_egress")
        .unwrap();
    assert_eq!(leak["axis"], "anonymity");
    assert_eq!(
        (me["action"].as_str(), me["anonymity"].as_u64()),
        (Some("clean"), Some(25))
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn webrtc_over_ipv6_first_does_not_hide_an_ipv4_split() {
    // The page asks the endpoint over IPv4 and IPv6; the IPv6 Allocate may
    // land first. Each IP version keeps its own address.
    for (n, version) in [(0u8, Version::HTTP_2), (1, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(40 + n, 50_040), CHROME_WINDOWS).await;
        visit.quic_hello = Some(tapped("chrome155_full"));
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        for udp in ["2a00:1450:4001:80b::2004", "81.2.69.160"] {
            state
                .honeypot
                .record_udp_egress(&visit.token, udp.parse().unwrap());
        }
        let me = visit.me(version, &probe_client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["network.udp_egress"],
            "{version:?} {}",
            me["signals"]
        );
        assert_eq!(me["server"]["udp_egress"], "81.2.69.160");
        assert_eq!(me["server"]["udp_egress_v6"], "2a00:1450:4001:80b::2004");
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn webrtc_over_ipv6_alone_is_no_finding_without_its_network() {
    // No ASN database here: the IPv6 egress cannot be classified, so the
    // dual-stack comparison stays silent.
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(42, 50_042), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    state
        .honeypot
        .record_udp_egress(&visit.token, "2003:e2:4f1a::5".parse().unwrap());
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(me["server"]["udp_egress"], Value::Null);
    assert_eq!(me["server"]["udp_egress_v6"], "2003:e2:4f1a::5");
    assert_eq!(me["server"]["udp_egress_v6_asn"], Value::Null);
}

#[tokio::test]
async fn scraper_fetching_every_image_in_the_html_trips_the_lazy_trap() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(25, 50_025), CHROME_WINDOWS).await;
    let all_imgs = visit.img_tiles_in_html();
    assert_eq!(
        all_imgs.len(),
        visit.tiles(|r| !matches!(r, Role::Css(_))).len()
    );
    visit.tiles_over_h3(&all_imgs).await;

    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    // Every required image arrived, so only the trap speaks.
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.decoy_trap"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["server"]["honeypot_trap"], true);
    assert!(
        me["server"]["honeypot_order"]
            .as_str()
            .unwrap()
            .contains("t@"),
        "{}",
        me["server"]
    );
    assert_documented(&me["signals"]);

    // A page that says it was hidden gets no trap points: Chrome 132 and
    // older request every lazy image while hidden, Chrome 133+ and a
    // prerender none, a Firefox 158 background tab the in-view ones. Under a
    // Chrome 133+ or Firefox UA its trap request still bars the relay and
    // the collapse.
    let hidden = patch(
        probe_client(&visit),
        json!({"assets": {"page_hidden": true}}),
    );
    let me = visit.me(Version::HTTP_2, &hidden).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
}

#[tokio::test]
async fn crawler_fetching_every_css_url_trips_the_exclusive_media_beacons() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(26, 50_026), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.required_tiles()).await;
    visit
        .tiles_over_h3(&visit.tiles(|r| matches!(r, Role::Css(_))))
        .await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.decoy_trap"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["server"]["honeypot_css_conflict"], true);
    assert_eq!(me["server"]["css_pointer"], Value::Null);
}

#[tokio::test]
async fn an_extension_s_fetch_of_every_beacon_is_no_decoy_hit() {
    // Dark Reader 4.9.133 (Chrome 155, Firefox 158) fetch()es every
    // background-image URL in the page's styles, the four beacons among them,
    // beside the browser's own loads: only the browser's beacon speaks, in both
    // routers and both scorers.
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(37, 50_370 + n as u16), CHROME_WINDOWS).await;
        let browser = visit.browser_tiles();
        visit.tiles_over_h3(&browser).await;
        visit.sec_fetch = SecFetch::Script;
        let beacons = visit.tiles(|r| matches!(r, Role::Css(_)));
        if version == Version::HTTP_3 {
            visit.tiles_over_h3(&beacons).await;
        } else {
            visit.tiles_over_tcp(&beacons).await;
        }
        let me = visit.me(version, &probe_client(&visit)).await;
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        assert_eq!(me["server"]["honeypot_css_conflict"], false);
        assert_eq!(me["server"]["css_pointer"], "fine");
        // Timed, but no decoy hit beside the browser's image loads.
        let order = me["server"]["honeypot_order"].as_str().unwrap();
        assert_eq!(order.split(' ').count(), browser.len(), "{order}");
        assert_eq!(
            me["server"]["behavior_samples"],
            browser.len() + beacons.len() + 1
        );
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
    }

    // The same fetches without Fetch Metadata count: a UA that sends none
    // cannot tell its scripts' requests from its image loads.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(37, 50_372), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    visit.sec_fetch = SecFetch::Absent;
    visit
        .tiles_over_h3(&visit.tiles(|r| matches!(r, Role::Css(_))))
        .await;
    visit.sec_fetch = SecFetch::Browser;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(findings(&me["signals"]), ["behavior.decoy_trap"]);
    assert_eq!(me["server"]["honeypot_css_conflict"], true);

    // Nor is a navigation's tuple a script's: curl_cffi's profiles send it on
    // every image they fetch, the trap included.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(37, 50_373), CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Navigation;
    visit.tiles_over_h3(&visit.img_tiles_in_html()).await;
    visit.sec_fetch = SecFetch::Browser;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(findings(&me["signals"]), ["behavior.decoy_trap"]);
    assert_eq!(me["server"]["honeypot_trap"], true);
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_script_s_fetch_of_the_trap_is_still_the_trap() {
    // A crawler renders the page, then fetch()es every `<img src>` for its
    // bytes (a common Puppeteer and Playwright pattern, and an extension
    // scraper's): unlike Dark Reader's beacons, the trap among them was not
    // picked out of the cascade, so it counts, in both routers.
    for (n, version) in [Version::HTTP_2, Version::HTTP_3].into_iter().enumerate() {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(38, 50_380 + n as u16), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.sec_fetch = SecFetch::Script;
        let images = visit.img_tiles_in_html();
        if version == Version::HTTP_3 {
            visit.tiles_over_h3(&images).await;
        } else {
            visit.tiles_over_tcp(&images).await;
        }
        let me = visit.me(version, &probe_client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["behavior.decoy_trap"],
            "{}",
            me["signals"]
        );
        assert_eq!(me["server"]["honeypot_trap"], true);
        assert!(
            me["server"]["honeypot_order"]
                .as_str()
                .unwrap()
                .contains("t@"),
            "{}",
            me["server"]
        );
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn a_client_whose_every_decoy_fetch_is_a_script_s_still_trips_the_decoys() {
    // A scanner that sends the page's `fetch()` tuple on every request (headers
    // copied from a fetch in DevTools, or an in-page `fetch()` client) makes no
    // image load at all: nothing tells its fetches from a script's, so they
    // count.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(39, 50_390), CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Script;
    let required = visit.required_tiles();
    visit.tiles_over_tcp(&required).await;
    visit
        .tiles_over_h3(&visit.tiles(|r| matches!(r, Role::Css(_))))
        .await;
    // Never reporting: the beacon conflict of labelled requests, which no
    // extension makes, and the missing report beside it.
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let f = page_fields(&lines[0]);
    assert_eq!(
        (f["score"], f["mods"], f["hp"].to_owned()),
        (
            "28",
            "behavior:8+honeypot:20",
            format!("{0}/{0}x", required.len())
        ),
        "{}",
        lines[0]
    );
    assert_eq!(
        f["codes"],
        "behavior.decoy_trap,behavior.page_without_probe"
    );

    // Every `<img>` and every CSS URL, then a report: the trap, and every
    // required image arrived.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(39, 50_391), CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Script;
    visit.tiles_over_h3(&visit.img_tiles_in_html()).await;
    visit
        .tiles_over_h3(&visit.tiles(|r| matches!(r, Role::Css(_))))
        .await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.decoy_trap"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["server"]["honeypot_trap"], true);
    assert_eq!(me["server"]["honeypot_css_conflict"], true);
    assert_eq!(
        me["server"]["honeypot_loaded"],
        me["server"]["honeypot_total"]
    );

    // The same unreported page without Fetch Metadata keeps the exemption a
    // UA that sends none needs: its extension's fetches look the same.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(39, 50_392), CHROME_WINDOWS).await;
    visit.sec_fetch = SecFetch::Absent;
    visit.tiles_over_tcp(&visit.required_tiles()).await;
    visit
        .tiles_over_tcp(&visit.tiles(|r| matches!(r, Role::Css(_))))
        .await;
    let lines = unreported_after(&state, 30);
    let f = page_fields(&lines[0]);
    assert_eq!(
        (f["score"], f["mods"], f["codes"]),
        (
            "20",
            "honeypot:20",
            "behavior.decoy_trap,behavior.page_without_probe"
        ),
        "{}",
        lines[0]
    );
}

#[tokio::test]
async fn decoys_fetched_without_a_pointer_beacon_are_logged_not_scored() {
    // In shadow: every required image but no pointer beacon, as a client that
    // read the decoy cascade as text fetches them, is named on the decision
    // line and changes nothing in the verdict.
    let state = AppState::for_tests();
    let rendered = peer(34, 50_034);
    let visit = Visit::start(&state, rendered, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let body = rendered_client(&visit);
    let me = visit.me(Version::HTTP_3, &body).await;
    assert_eq!(me["server"]["css_pointer"], "fine");
    let line = logged_me_verdict();
    assert!(line.contains(" proto=h3 "), "{line}");
    assert!(line.contains(" shadow=decoy_no_pointer:0 "), "{line}");

    let text = peer(35, 50_035);
    let visit = Visit::start(&state, text, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.required_tiles()).await;
    let body = rendered_client(&visit);
    let shadowed = visit.me(Version::HTTP_3, &body).await;
    assert_eq!(shadowed["server"]["css_pointer"], Value::Null);
    assert_eq!(
        shadowed["server"]["honeypot_loaded"],
        shadowed["server"]["honeypot_total"]
    );
    assert_eq!(codes(&shadowed["signals"]), codes(&me["signals"]));
    assert_eq!(shadowed["score"], me["score"]);
    assert!(shadowed.get("shadow").is_none(), "{shadowed}");
    let line = logged_me_verdict();
    assert!(line.contains(" shadow=decoy_no_pointer:1 "), "{line}");

    // One required image short, the page is not judged.
    let short = peer(36, 50_036);
    let visit = Visit::start(&state, short, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.required_tiles()[1..]).await;
    visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    let line = logged_me_verdict();
    assert!(line.contains(" proto=h3 "), "{line}");
    assert!(!line.contains("shadow="), "{line}");
}

#[tokio::test]
async fn css_engine_without_a_pointing_device_under_a_desktop_ua_is_headless() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(27, 50_027), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.required_tiles()).await;
    visit
        .tiles_over_h3(&visit.tiles(|r| r == Role::Css(Media::NoPointer)))
        .await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["css_pointer"], "none");
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.input_device"],
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn screen_values_redefined_in_js_disagree_with_css_media() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(28, 50_028), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    // An injector set screen.width/height = 2560x1440 over a 1920x1080 display.
    let spoofed = patch(
        probe_client(&visit),
        json!({"screen": {"width": 2560, "height": 1440, "avail_width": 2560, "avail_height": 1400}}),
    );
    let me = visit.me(Version::HTTP_2, &spoofed).await;
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.css_media"],
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn tiles_fetched_from_another_address_do_not_count_for_this_page() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(30, 50_030), CHROME_WINDOWS).await;
    let mut elsewhere = Visit::start(&state, peer(31, 50_031), CHROME_WINDOWS).await;
    elsewhere.token = visit.token.clone(); // replays the victim page's tile URLs
    for n in 1..=5u8 {
        let (status, _, _) = elsewhere
            .tcp(
                Method::GET,
                &format!("/h/{}/{n}.bmp", visit.token),
                Vec::new(),
            )
            .await;
        assert!(status.is_success() || status.is_client_error());
    }
    elsewhere.tiles_over_h3(&[1, 2, 3, 4, 5]).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["honeypot_loaded"], 0);
    // Nor do they time this page: its series holds only the POST itself.
    assert_eq!(me["server"]["behavior_samples"], 1);
}

// ---------------------------------------------------------------------------
// Request timing: the page token's series
// ---------------------------------------------------------------------------

#[tokio::test]
async fn flooding_one_decoy_is_a_request_burst_on_both_transports() {
    let state = AppState::for_tests();
    let peer_tcp = peer(70, 50_070);
    replay_handshake(&state, peer_tcp, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer_tcp, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    // Refetches of a tile the page already has still count as requests.
    visit
        .tiles_over_tcp(&[visit.required_tiles()[0]; 100])
        .await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.request_timing"],
        "{}",
        me["signals"]
    );
    assert!(me["server"]["req_count_10s"].as_u64().unwrap() >= 100);
    assert_documented(&me["signals"]);

    let visit = Visit::start(&state, peer(71, 50_071), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    visit.tiles_over_h3(&[visit.required_tiles()[0]; 100]).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.request_timing"],
        "{}",
        me["signals"]
    );
    assert!(me["server"]["req_count_10s"].as_u64().unwrap() >= 100);
    assert_documented(&me["signals"]);
    // Kept up past 240 in a minute, it is a crawl.
    visit.tiles_over_h3(&[visit.required_tiles()[0]; 241]).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    let timing = signal(&me, "behavior.request_timing");
    assert!(
        timing["message"].as_str().unwrap().contains("Sustained"),
        "{timing}"
    );
}

#[tokio::test]
async fn a_metronomic_page_token_series_reaches_the_verdict() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(72, 50_072), CHROME_WINDOWS).await;
    // A script polled with the page's token every 5 s for the last minute.
    let now = crate::behavior::now_us();
    for i in 0..11 {
        state
            .behavior
            .record_session(&visit.token, now - (55 - 5 * i) * 1_000_000);
    }
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["behavior.request_timing"],
        "{}",
        me["signals"]
    );
    let timing = signal(&me, "behavior.request_timing");
    assert!(
        timing["message"]
            .as_str()
            .unwrap()
            .contains("Robotic request cadence"),
        "{timing}"
    );
    assert_documented(&me["signals"]);
}

/// `me_verdict seq=` is the server's count of admitted `/me` requests on the
/// page token, over either transport; the v21 observation is not one.
#[tokio::test]
async fn verdict_sequence_counts_me_posts_on_both_paths() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(74, 50_074), CHROME_WINDOWS).await;
    let seq = || {
        state
            .honeypot
            .summary(&visit.token, visit.peer.ip(), false)
            .verdicts
    };
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let client = probe_client(&visit);
    visit.me(Version::HTTP_2, &client).await;
    assert_eq!(seq(), 1);
    visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!(seq(), 1);
    visit
        .me(Version::HTTP_3, &patch(client, json!({"live": true})))
        .await;
    assert_eq!(seq(), 2);
}

#[tokio::test]
async fn live_updates_do_not_add_cadence_samples() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(73, 50_073), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let client = probe_client(&visit);
    let me = visit.me(Version::HTTP_2, &client).await;
    let s0 = me["server"]["behavior_samples"].as_u64().unwrap();
    assert_eq!(s0, visit.browser_tiles().len() as u64 + 1);
    // Live re-POSTs follow the visitor's gestures, which assistive tech on a
    // touch device can pace like a schedule.
    let live = patch(client.clone(), json!({"live": true}));
    for version in [Version::HTTP_2, Version::HTTP_3, Version::HTTP_3] {
        let me = visit.me(version, &live).await;
        assert_eq!(me["server"]["behavior_samples"], s0, "{version:?}");
    }
    let me = visit.me(Version::HTTP_2, &client).await;
    assert_eq!(me["server"]["behavior_samples"], s0 + 1);
}

/// Only page tokens have a series: rotating source addresses cannot fill the
/// tracker and make new page tokens fail open.
#[tokio::test]
async fn requests_are_not_tracked_per_address() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer6(75, 50_075), CHROME_WINDOWS).await;
    assert_eq!(state.behavior.tracked_series(), 0);
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    assert_eq!(state.behavior.tracked_series(), 1);
    let client = probe_client(&visit);
    let me = visit.me(Version::HTTP_2, &client).await;
    let tiles = visit.browser_tiles().len() as u64;
    assert_eq!(me["server"]["behavior_samples"], tiles + 1);
    let me = visit.me(Version::HTTP_3, &client).await;
    assert_eq!(me["server"]["behavior_samples"], tiles + 2);
    assert_eq!(state.behavior.tracked_series(), 1);
}

// ---------------------------------------------------------------------------
// Passive TCP fingerprint, replayed through the packet parser
// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_rtt_is_measured_from_the_replayed_syn_and_ack() {
    let state = AppState::for_tests();
    let peer = peer(40, 50_040);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_400);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    let server = &me["server"];
    assert_eq!(server["p0f_label"], "WINDOWS_OK");
    assert_eq!(server["rtt_exact"], true);
    assert!(
        (server["rtt_ms"].as_f64().unwrap() - 23.4).abs() < 0.01,
        "{}",
        server["rtt_ms"]
    );
    assert_eq!(server["mss"], 1460);
    // PacketBuilder writes DF and IP-ID 0; shown, not scored.
    let syn_ip = json!({"df": true, "id_zero": true, "ip_ecn": 0, "tcp_ecn": "off"});
    assert_eq!(server["syn_ip"], syn_ip);
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    let obs = visit
        .post(
            Version::HTTP_2,
            "/api/fp/observation",
            probe_observation(&visit).to_string().into_bytes(),
        )
        .await;
    assert_eq!(obs["network_fp"]["components"]["syn_ip"], syn_ip);
    assert!(
        findings(&obs["risk"]["signals"]).is_empty(),
        "{}",
        obs["risk"]
    );
}

#[tokio::test]
async fn windows_user_agent_over_a_linux_stack_is_a_spoof_tell() {
    let state = AppState::for_tests();
    let peer = peer(41, 50_041);
    replay_handshake(&state, peer, LINUX_CLASSIC, 30_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["p0f_label"], "UNIX_OK");
    assert_eq!(findings(&me["signals"]), ["consistency.os_user_agent"]);
    assert_eq!(me["action"], "challenge");
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn one_image_still_loading_is_no_second_source_for_a_block() {
    let state = AppState::for_tests();
    let peer = peer(44, 50_044);
    replay_handshake(&state, peer, LINUX_CLASSIC, 30_000);
    let mut visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    // The eager images and the CSS beacon arrived; one lazy-in-view image was
    // asked for after layout and is still on its way.
    let fetched = visit.tiles(|r| matches!(r, Role::Eager | Role::Css(Media::Fine)));
    visit.tiles_over_h3(&fetched).await;
    let lazy = visit.tiles(|r| r == Role::LazyInView);
    let (late, arrived) = lazy.split_last().unwrap();
    visit.tiles_over_h3(arrived).await;
    visit.tiles_in_flight(&[*late]).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(
        me["server"]["honeypot_loaded"].as_u64() < me["server"]["honeypot_total"].as_u64(),
        "{}",
        me["server"]
    );
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.os_user_agent", "behavior.asset_honeypot"]
    );
    // 70 + 6 reaches the block score; with no worker the mismatch is undecided.
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(76), Some("challenge"))
    );

    // With the worker agreeing, the CSS beacon still shows a rendering
    // browser: the Linux stack is a relay's, the late image stays a weak hit.
    let rendered = patch(
        probe_client(&visit),
        json!({"contexts": {"reported": true,
            "main": {"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"], "hardware_concurrency": 8, "timezone": "Europe/Berlin"},
            "worker": {"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"], "hardware_concurrency": 8, "timezone": "Europe/Berlin"}}}),
    );
    let me = visit.me(Version::HTTP_2, &rendered).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.tcp_relay", "behavior.asset_honeypot"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(6), Some("clean"))
    );
    assert_documented(&me["signals"]);

    // A replayed payload beside the eager images and the beacon alone: no
    // lazy-in-view image was asked for, so nothing shows a laid-out page and
    // the agreeing worker proves no relay. Undecided, as without the worker.
    let replay = Visit::start(&state, peer, CHROME_WINDOWS).await;
    replay
        .tiles_over_h3(&replay.tiles(|r| matches!(r, Role::Eager | Role::Css(Media::Fine))))
        .await;
    let replayed = patch(rendered.clone(), json!({"hp_token": replay.token}));
    let me = replay.me(Version::HTTP_2, &replayed).await;
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.os_user_agent", "behavior.asset_honeypot"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(76), Some("challenge"))
    );

    // UA-CH naming Linux decides the spoof: the mismatch is a block modality
    // again, and the late image is still no second source.
    visit.ch_platform = Some("\"Linux\"");
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(
        findings(&me["signals"]).contains(&"behavior.asset_honeypot".to_owned()),
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(76), Some("challenge")),
        "{}",
        me["signals"]
    );
}

#[tokio::test]
async fn a_direct_observation_call_needs_two_modalities_for_review_block() {
    // `/api/fp/observation` called without the homepage, whose probe caps v21
    // at challenge: v21's own gate decides, on both listeners.
    let state = AppState::for_tests();
    for (version, last) in [(Version::HTTP_2, 98), (Version::HTTP_3, 99)] {
        let peer = peer(last, 50_000 + u16::from(last));
        replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
        let mut visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
        // The body alone reaches the band: a driver's globals, a broken
        // permission state, a Mac navigator.platform under Windows hints, a
        // Windows UA and a Direct3D renderer.
        let spoofed = patch(
            probe_observation(&visit),
            json!({"hp_token": null, "automation": true, "permission_anomaly": true,
                   "platform": "MacIntel"}),
        );
        let risk = visit.observation(version, &spoofed).await;
        let automation = |risk: &Value| -> Vec<String> {
            risk["signals"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|s| s["axis"] == "automation")
                .map(|s| s["code"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            automation(&risk),
            [
                "automation.driver_property",
                "automation.permission_inconsistency",
                "consistency.platform",
                "consistency.platform",
                "consistency.platform"
            ],
            "{version:?}"
        );
        assert_eq!(
            (risk["bot_score"].as_u64(), risk["final_action"].as_str()),
            (Some(85), Some("challenge")),
            "{version:?}"
        );
        assert_documented(&risk["signals"]);
        // The POST without Origin: the request itself is the second source.
        visit.sends_origin = false;
        let risk = visit.observation(version, &spoofed).await;
        assert_eq!(
            automation(&risk).last().map(String::as_str),
            Some("protocol.fetch_metadata"),
            "{}",
            risk["signals"]
        );
        assert_eq!(
            (risk["bot_score"].as_u64(), risk["final_action"].as_str()),
            (Some(95), Some("review_block")),
            "{version:?}"
        );
        // navigator.webdriver needs no second source.
        visit.sends_origin = true;
        let driven = patch(
            probe_observation(&visit),
            json!({"hp_token": null, "webdriver": true, "automation": true,
                   "permission_anomaly": true}),
        );
        let risk = visit.observation(version, &driven).await;
        assert_eq!(
            (risk["bot_score"].as_u64(), risk["final_action"].as_str()),
            (Some(80), Some("review_block")),
            "{version:?}: {}",
            risk["signals"]
        );
        // Decision log only: the API answer keeps its documented fields.
        assert!(risk.get("modalities").is_none() && risk.get("gated").is_none());
    }
}

#[tokio::test]
async fn tunnel_mss_alone_is_a_carrier_path_not_a_vpn_finding() {
    let state = AppState::for_tests();
    let peer = peer(42, 50_042);
    replay_handshake(
        &state,
        peer,
        Stack::Windows {
            window: 65535,
            mss: 1380,
        },
        30_000,
    );
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    // The label keeps the observation; the finding needs independent tunnel
    // evidence (a hosting exit, RTT, DNS, WebRTC...), which this visit lacks.
    assert_eq!(me["server"]["p0f_label"], "WINDOWS_VPN");
    assert!(
        !findings(&me["signals"]).contains(&"network.vpn_proxy".to_owned()),
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_webrtc_address_beside_the_own_udp_egress_does_not_make_a_carrier_mss_a_vpn() {
    // A phone on a mobile carrier: MSS 1360, a WebRTC address the server never
    // saw, and its Allocate at the TURN endpoint from the connection's own
    // address.
    let state = AppState::for_tests();
    let with_webrtc = |visit: &Visit, address: &str| {
        let mut client = probe_client(visit);
        client["webrtc"]["public_ips"] = json!([address]);
        client["webrtc"]["host_candidates"] = json!([address]);
        client["webrtc"]["mdns_only"] = json!(false);
        client
    };
    for (n, turn, address, found, anonymity) in [
        // The mobile interface's RFC 6598 address: inside the carrier's NAT.
        (60u8, true, "100.64.5.6", vec![], 0),
        // Another address on the device: weak, and no VPN.
        (61, true, "25.10.20.30", vec!["network.webrtc_split"], 8),
        // Without the endpoint's observation it still confirms the clamp.
        (
            62,
            false,
            "25.10.20.30",
            vec!["network.webrtc_split", "network.vpn_proxy"],
            30,
        ),
    ] {
        let peer = peer(n, 50_000 + u16::from(n));
        let linux = Stack::Linux {
            window: 65535,
            mss: 1360,
        };
        replay_handshake(&state, peer, linux, 30_000);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        if turn {
            state.honeypot.record_udp_egress(&visit.token, peer.ip());
        }
        let me = visit
            .me(Version::HTTP_2, &with_webrtc(&visit, address))
            .await;
        assert_eq!(me["server"]["p0f_label"], "UNIX_VPN", "{}", me["server"]);
        assert_eq!(
            findings(&me["signals"]),
            found,
            "{address} {}",
            me["signals"]
        );
        assert_eq!(me["anonymity"], anonymity, "{address} {}", me["signals"]);
        if n == 61 {
            assert_eq!(me["anonymity_flags"], json!(["WebRTC address"]));
        }
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn native_ipv6_mss_is_judged_against_the_ipv6_header() {
    // IPv6 headers are 20 bytes longer: MSS 1400 there is MTU 1460, not a
    // clamp; MSS 1380 is MTU 1440, the same cutoff as IPv4's MSS 1400.
    let state = AppState::for_tests();
    for (port, mss, label, mtu, reduced) in [
        (50_045, 1400, "UNIX_OK", 1460, false),
        (50_046, 1380, "UNIX_VPN", 1440, true),
    ] {
        let peer = peer6(45, port);
        let linux = Stack::Linux { window: 65535, mss };
        replay_handshake(&state, peer, linux, 30_000);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        let server = &me["server"];
        assert_eq!(server["p0f_label"], label, "{server}");
        assert_eq!(server["mtu"], mtu, "{server}");
        assert_eq!(server["mtu_reduced"], reduced, "{server}");
        let found = findings(&me["signals"]);
        for code in ["network.mtu", "network.vpn_proxy"] {
            assert!(!found.contains(&code.to_owned()), "{found:?}");
        }
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn ipv6_extension_headers_on_the_syn_are_a_transport_finding() {
    // A Linux Chrome whose SYN carries a Destination Options header (a
    // DPI-circumvention tool, operator telemetry, a crafted packet).
    let state = AppState::for_tests();
    let peer = peer6(47, 50_047);
    let linux = Stack::Linux {
        window: 64_800,
        mss: 1440,
    };
    replay_handshake_ip(&state, peer, linux, 30_000, IpExtra::V6DestOpts);
    let visit = Visit::start(&state, peer, CHROME_LINUX).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["p0f_label"], "UNIX_OK", "{}", me["server"]);
    assert_eq!(findings(&me["signals"]), ["network.stack_anomaly"]);
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(40), Some("observe"))
    );
    assert_documented(&me["signals"]);

    // The page rendered and its worker agrees: something on the path.
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(findings(&me["signals"]), ["network.interception"]);
    assert_eq!(me["score"], 1);
    // No TLS was touched: a filter on the path, not TLS interception.
    assert_eq!(me["anonymity_flags"], json!(["proxy"]));
    assert_documented(&me["signals"]);

    // v21 mirrors both: the filter on a rendered page, else the SYN's own.
    let mut observation = probe_observation(&visit);
    for (worker, code, points) in [
        ("110101", "network.interception", 0),
        ("", "network.stack_anomaly", 40),
    ] {
        observation["media_codecs_worker"] = json!(worker);
        let risk = visit.observation(Version::HTTP_2, &observation).await;
        assert_eq!(findings(&risk["signals"]), [code], "{}", risk["signals"]);
        assert_eq!(risk["protocol_mismatch_score"], points, "{risk}");
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn a_syn_sent_in_ip_fragments_is_a_stack_anomaly_in_both_scorers() {
    // A Linux Chrome whose SYN arrived in two IP fragments (zapret2's
    // `ipfrag` on a SYN, an evasion tool), over each IP version.
    let linux = Stack::Linux {
        window: 64_240,
        mss: 1440,
    };
    for peer in [peer(48, 50_048), peer6(48, 50_048)] {
        let state = AppState::for_tests();
        replay_handshake_ip(&state, peer, linux, 30_000, IpExtra::Fragmented);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(me["server"]["p0f_label"], "UNIX_OK", "{}", me["server"]);
        assert_eq!(findings(&me["signals"]), ["network.stack_anomaly"]);
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(40), Some("observe"))
        );
        assert_documented(&me["signals"]);

        // The page rendered and its worker agrees: still the client's own
        // packet, no proxy on the path.
        let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
        assert_eq!(findings(&me["signals"]), ["network.stack_anomaly"]);
        assert_eq!(me["score"], 40);

        let risk = visit
            .observation(Version::HTTP_2, &probe_observation(&visit))
            .await;
        assert_eq!(risk["protocol_mismatch_score"], 40, "{risk}");
        assert!(
            codes(&risk["signals"]).contains(&"network.stack_anomaly".to_owned()),
            "{}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);
    }

    // The same visit with a whole SYN.
    let state = AppState::for_tests();
    let peer = peer(49, 50_049);
    replay_handshake(&state, peer, linux, 30_000);
    let visit = Visit::start(&state, peer, CHROME_LINUX).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(!codes(&me["signals"]).contains(&"network.stack_anomaly".to_owned()));
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!(risk["protocol_mismatch_score"], 0, "{risk}");
}

#[tokio::test]
async fn a_scanner_syn_in_ip_fragments_is_decisive() {
    // nmap -sS -f: MSS alone, window 1024, in fragments. Whole, the same SYN
    // has one crafting tell and is only scanner-shaped.
    let nmap = Stack::MssOnly { window: 1024 };
    for (extra, label) in [
        (IpExtra::Fragmented, "BOT_SCANNER"),
        (IpExtra::None, "SPARSE_SYN"),
    ] {
        let state = AppState::for_tests();
        let peer = peer(50, 50_050);
        replay_handshake_ip(&state, peer, nmap, 30_000, extra);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(me["server"]["p0f_label"], label, "{}", me["server"]);
        let found = codes(&me["signals"]);
        assert!(found.contains(&"network.scanner".to_owned()), "{found:?}");
        assert!(
            !found.contains(&"network.stack_anomaly".to_owned()),
            "{found:?}"
        );
        let risk = visit
            .observation(Version::HTTP_2, &probe_observation(&visit))
            .await;
        assert_eq!(
            findings(&risk["signals"])
                .iter()
                .filter(|c| c.starts_with("network."))
                .collect::<Vec<_>>(),
            ["network.scanner"],
            "{}",
            risk["signals"]
        );
        if label == "BOT_SCANNER" {
            assert_eq!(me["action"], "block");
            assert_eq!(risk["final_action"], "review_block", "{risk}");
        }
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn current_windows_and_linux_syns_are_cross_checked() {
    // Current Windows and Linux open with window 64240. The option layout,
    // not the window, names the OS family, so the UA is checked against it.
    for (stack, ua, label) in [
        (
            Stack::Windows {
                window: 64240,
                mss: 1460,
            },
            CHROME_WINDOWS,
            "WINDOWS_OK",
        ),
        (LINUX_CURRENT, CHROME_LINUX, "UNIX_OK"),
    ] {
        let state = AppState::for_tests();
        let peer = peer(43, 50_043);
        replay_handshake(&state, peer, stack, 20_000);
        let visit = Visit::start(&state, peer, ua).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(me["server"]["p0f_label"], label);
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        assert_documented(&me["signals"]);
    }

    // A Windows UA over the Linux stack, from a probe without a worker report:
    // nothing proves a relay, so the mismatch stays (not as a block modality).
    let state = AppState::for_tests();
    let peer = peer(44, 50_044);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(findings(&me["signals"]), ["consistency.os_user_agent"]);
    assert_eq!(me["action"], "challenge");
    assert_documented(&me["signals"]);
    // v21 has no OS-vs-SYN rule.
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert!(
        !codes(&risk["signals"]).contains(&"consistency.os_user_agent".to_owned()),
        "{}",
        risk["signals"]
    );
}

/// What Safari on a Mac reports from a page that rendered: no client hints,
/// an Apple GPU, and a worker that sees the same browser.
fn safari_client(visit: &Visit) -> Value {
    let context = json!({"ua": visit.ua, "platform": "MacIntel", "languages": ["en-US"],
        "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
    patch(
        probe_client(visit),
        json!({"js": {"platform": "MacIntel", "ua_data_platform": null},
               "webgl": {"vendor": "Apple Inc.", "renderer": "Apple GPU"},
               "contexts": {"reported": true, "main": context, "worker": context}}),
    )
}

/// A page load over loopback whose three `/ws` connections carry `stack` in
/// their replayed SYNs. The visit's own requests then go over HTTP/3 from a
/// port outside the ephemeral range: a QUIC connection, with no SYN.
async fn visit_with_websocket_syns(ua: &'static str, stack: Stack) -> Visit {
    visit_with_websocket_hellos(ua, stack, [None, None, None]).await
}

/// [`visit_with_websocket_syns`] whose `i`-th `/ws` connection also sent
/// `hellos[i]` (one TLS record), as the listener's tap reads it.
async fn visit_with_websocket_hellos(
    ua: &'static str,
    stack: Stack,
    hellos: [Option<Vec<u8>>; 3],
) -> Visit {
    visit_with_websocket_hellos_in(AppState::for_tests(), ua, stack, hellos).await
}

/// [`visit_with_websocket_hellos`] on a state the test prepared.
async fn visit_with_websocket_hellos_in(
    state: AppState,
    ua: &'static str,
    stack: Stack,
    hellos: [Option<Vec<u8>>; 3],
) -> Visit {
    visit_with_websockets(state, ua, |state, i, client| {
        replay_handshake(state, client, stack, 30_000);
        if let Some(hello) = &hellos[i] {
            replay_hello(state, client, hello);
        }
    })
    .await
}

/// A page load over loopback on `state` whose `i`-th `/ws` connection's
/// packets `on_connect(state, i, client)` replays once its port is known.
async fn visit_with_websockets(
    state: AppState,
    ua: &'static str,
    on_connect: impl Fn(&AppState, usize, SocketAddr),
) -> Visit {
    visit_with_websockets_from(state, IpAddr::V4(Ipv4Addr::LOCALHOST), ua, on_connect).await
}

/// [`visit_with_websockets`] with every connection, the page's, its `/ws`
/// ones and the visit's own, seen as coming from `ip` (their ports kept).
async fn visit_with_websockets_from(
    state: AppState,
    ip: IpAddr,
    ua: &'static str,
    on_connect: impl Fn(&AppState, usize, SocketAddr),
) -> Visit {
    bot_score::set_h3_enabled(true);
    let server = serve_loopback_as(&state, ip).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .user_agent(ua)
        .build()
        .unwrap();
    let html = http
        .get(format!("http://{server}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let token = html.split("/h/").nth(1).unwrap().split('/').next().unwrap();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let syn = |client: SocketAddr| {
        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        on_connect(&state, i, SocketAddr::new(ip, client.port()));
    };
    let zero = std::time::Duration::ZERO;
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    Visit {
        app: build_app(state.clone()),
        state,
        peer: SocketAddr::new(ip, 61_000),
        ua,
        ch_platform: Visit::ch_platform(ua),
        sec_ch_ua: None,
        sni: Some(HOST),
        sends_sec_fetch_user: false,
        sec_fetch: SecFetch::Browser,
        sends_origin: true,
        accept_language: Some("en-US,en;q=0.9"),
        extra_headers: Vec::new(),
        tcp_prefix: None,
        quic_hello: None,
        quic_dcid: None,
        preface: None,
        quic_rtt: None,
        tcp_conn: Default::default(),
        quic_conn: Default::default(),
        token: token.to_owned(),
        html,
    }
}

fn assert_tcp_relay(me: &Value) {
    assert_eq!(
        findings(&me["signals"]),
        ["network.tcp_relay"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["signals"][0]["axis"], "anonymity");
    assert_eq!(me["score"], 1);
    assert!(
        me["anonymity_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("relay")),
        "{}",
        me["anonymity_flags"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn apple_ua_over_a_linux_relay_is_a_tcp_relay() {
    // iCloud Private Relay or a proxy VPN app: Safari renders the page and
    // agrees with itself, but a Linux machine opened the TCP connection.
    let state = AppState::for_tests();
    let peer = peer(45, 50_045);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let visit = Visit::start(&state, peer, SAFARI).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &safari_client(&visit)).await;
    assert_tcp_relay(&me);
    let relay = me["signals"][0]["message"].as_str().unwrap();
    assert!(
        relay.ends_with("(SYN from a Linux stack, User-Agent says Apple)"),
        "{relay}"
    );

    // Over HTTP/3 the stack is the page load's own, from its /ws SYNs.
    let visit = visit_with_websocket_syns(SAFARI, LINUX_CURRENT).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &safari_client(&visit)).await;
    assert_eq!(me["protocol"], "h3");
    assert_eq!(me["server"]["p0f_label"], "UNIX_OK", "{}", me["server"]);
    assert_eq!(me["server"]["fp_exact"], true);
    assert_tcp_relay(&me);
    // Their IP-layer bits too, on both h3 arms (PacketBuilder writes DF, ID 0).
    let syn_ip = json!({"df": true, "id_zero": true, "ip_ecn": 0, "tcp_ecn": "off"});
    assert_eq!(me["server"]["syn_ip"], syn_ip, "{}", me["server"]);
    let obs = visit
        .post(
            Version::HTTP_3,
            "/api/fp/observation",
            probe_observation(&visit).to_string().into_bytes(),
        )
        .await;
    assert_eq!(obs["network_fp"]["components"]["syn_ip"], syn_ip);
}

#[tokio::test]
async fn relay_with_an_environment_finding_is_not_blocked() {
    let sorted = |me: &Value| {
        let mut found = findings(&me["signals"]);
        found.sort();
        found
    };
    let linux_syn = LINUX_CURRENT;
    let windows_syn = Stack::Windows {
        window: 64240,
        mss: 1460,
    };

    // (a) A GPU-less VDI (WARP) behind the relay keeps only its own points.
    // A no-PDF policy is no finding alone.
    let state = AppState::for_tests();
    let relayed = peer(46, 50_046);
    replay_handshake(&state, relayed, linux_syn, 20_000);
    let visit = Visit::start(&state, relayed, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let vdi = patch(
        rendered_client(&visit),
        json!({"webgl": {"vendor": "Google Inc. (Microsoft)", "renderer": WARP_RENDERER},
               "webgpu": {"adapter": false, "vendor": ""}}),
    );
    let me = visit.me(Version::HTTP_2, &vdi).await;
    assert_eq!(
        sorted(&me),
        ["browser.software_gpu", "network.tcp_relay"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["action"], "clean");
    assert_documented(&me["signals"]);
    let no_pdf = patch(
        rendered_client(&visit),
        json!({"js": {"plugins": 0, "pdf_viewer_enabled": false, "headless_hints": ["no_plugins"]}}),
    );
    let me = visit.me(Version::HTTP_2, &no_pdf).await;
    assert_eq!(sorted(&me), ["network.tcp_relay"], "{}", me["signals"]);

    // (c) The same client without a worker answer: nothing proves the relay.
    // The mismatch stays, but not as a block modality.
    let no_worker = patch(vdi, json!({"contexts": {"worker": null}}));
    let me = visit.me(Version::HTTP_2, &no_worker).await;
    assert!(
        codes(&me["signals"]).contains(&"consistency.os_user_agent".to_owned()),
        "{}",
        me["signals"]
    );
    assert_eq!(me["action"], "challenge", "score {}", me["score"]);

    // (b) A GPU-less VM behind its NAT engine: SwiftShader, a Windows host's
    // SYN under a Linux UA.
    let state = AppState::for_tests();
    let vm = peer(47, 50_047);
    replay_handshake(&state, vm, windows_syn, 20_000);
    let visit = Visit::start(&state, vm, CHROME_LINUX).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let swiftshader = patch(
        rendered_client(&visit),
        json!({"webgl": {"vendor": "Google Inc. (Google)",
               "renderer": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"}}),
    );
    let me = visit.me(Version::HTTP_2, &swiftshader).await;
    assert_eq!(
        sorted(&me),
        ["automation.headless_hint", "network.tcp_relay"],
        "{}",
        me["signals"]
    );
    assert_ne!(me["action"], "block");
    assert_documented(&me["signals"]);

    // (d) A lazy-in-view decoy still loading when the probe reported.
    let state = AppState::for_tests();
    let loading = peer(48, 50_048);
    replay_handshake(&state, loading, linux_syn, 20_000);
    let visit = Visit::start(&state, loading, CHROME_WINDOWS).await;
    let missing = visit.tiles(|r| r == Role::LazyInView)[0];
    let fetched: Vec<u8> = visit
        .browser_tiles()
        .into_iter()
        .filter(|&n| n != missing)
        .collect();
    visit.tiles_over_h3(&fetched).await;
    visit.tiles_in_flight(&[missing]).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        sorted(&me),
        ["behavior.asset_honeypot", "network.tcp_relay"],
        "{}",
        me["signals"]
    );
    assert_ne!(me["action"], "block");

    // (e) Opened in a background tab: a hidden Chrome 133+ page asks for no
    // lazy image until it is shown, then for the in-view ones and never the
    // trap (Chrome 133-155). Shown before the verdict, it is still the relay.
    let state = AppState::for_tests();
    let hidden = peer(55, 50_055);
    replay_handshake(&state, hidden, linux_syn, 20_000);
    let visit = Visit::start(&state, hidden, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let background = patch(
        rendered_client(&visit),
        json!({"assets": {"page_hidden": true}}),
    );
    let me = visit.me(Version::HTTP_2, &background).await;
    assert_tcp_relay(&me);

    // A page that says it was hidden and asked for every image in the HTML,
    // the trap too, under a Chrome 145 UA: the claim spares it the trap's
    // points, not the mismatch.
    let state = AppState::for_tests();
    let every_image = peer(57, 50_057);
    replay_handshake(&state, every_image, linux_syn, 20_000);
    let visit = Visit::start(&state, every_image, CHROME_WINDOWS).await;
    let mut tiles = visit.img_tiles_in_html();
    tiles.extend(visit.tiles(|r| r == Role::Css(Media::Fine)));
    visit.tiles_over_h3(&tiles).await;
    let background = patch(
        rendered_client(&visit),
        json!({"assets": {"page_hidden": true}}),
    );
    let me = visit.me(Version::HTTP_2, &background).await;
    assert_eq!(me["server"]["honeypot_trap"], true);
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.os_user_agent"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["action"], "challenge");

    // (f) The same background tab in Chrome 132 or older (Windows 7/8.1 stay on
    // 109): it requests every lazy image while hidden, the trap too (Chrome for
    // Testing 120, 131, 132). The hidden claim is the client's and excuses the
    // trap under no UA: undecided, as the Chrome 145 claim above.
    const CHROME_132: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/132.0.0.0 Safari/537.36";
    let state = AppState::for_tests();
    let old_chrome = peer(58, 50_058);
    replay_handshake(&state, old_chrome, linux_syn, 20_000);
    let mut visit = Visit::start(&state, old_chrome, CHROME_132).await;
    visit.sec_ch_ua = Some("\"Chromium\";v=\"132\", \"Not A(Brand\";v=\"8\"");
    let mut tiles = visit.img_tiles_in_html();
    tiles.extend(visit.tiles(|r| r == Role::Css(Media::Fine)));
    visit.tiles_over_h3(&tiles).await;
    let background = patch(
        rendered_client(&visit),
        json!({"assets": {"page_hidden": true}}),
    );
    let me = visit.me(Version::HTTP_2, &background).await;
    assert_eq!(me["server"]["honeypot_trap"], true);
    assert_eq!(
        findings(&me["signals"]),
        ["consistency.os_user_agent"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["action"], "challenge");
}

#[tokio::test]
async fn windows_without_a_gpu_is_a_soft_signal_and_swiftshader_a_headless_tell() {
    // An Edge on Windows that draws WebGL with WARP, the adapter Chromium 144+
    // falls back to without a usable GPU (VMs, VDI, remote desktops,
    // acceleration off), is not scored as headless (25).
    let state = AppState::for_tests();
    let peer = peer(97, 50_097);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let warp = patch(
        rendered_client(&visit),
        json!({"webgl": {"vendor": "Google Inc. (Microsoft)", "renderer": WARP_RENDERER},
               "webgpu": {"adapter": false, "vendor": ""}}),
    );
    let me = visit.me(Version::HTTP_2, &warp).await;
    assert_eq!(
        findings(&me["signals"]),
        ["browser.software_gpu"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(8), Some("clean"))
    );
    assert_eq!(signal(&me, "browser.software_gpu")["category"], "browser");
    assert_documented(&me["signals"]);
    // WARP runs only on Windows: it must not underline the Win32 segment of
    // the homepage summary as `browser.gpu` findings do.
    assert_eq!(homepage_segment("browser.software_gpu"), None);
    assert_eq!(homepage_segment("browser.gpu"), Some("platform"));
    // v21 does not judge software renderers.
    let observation = patch(
        probe_observation(&visit),
        json!({"gpu": WARP_RENDERER, "webgpu_vendor": ""}),
    );
    let risk = visit.observation(Version::HTTP_2, &observation).await;
    assert_eq!(
        (risk["bot_score"].as_u64(), risk["final_action"].as_str()),
        (Some(0), Some("allow")),
        "{}",
        risk["signals"]
    );

    // SwiftShader as Chromium names it on Windows: the headless tell.
    let swiftshader = patch(
        rendered_client(&visit),
        json!({"webgl": {"vendor": "Google Inc. (Google)",
               "renderer": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
               "params": "8192|16384|8192|8192x8192|16|32"},
               "webgpu": {"adapter": false, "vendor": ""}}),
    );
    let me = visit.me(Version::HTTP_2, &swiftshader).await;
    assert_eq!(
        findings(&me["signals"]),
        ["automation.headless_hint"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 25);
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_browser_set_to_download_pdfs_is_no_headless_tell_alone() {
    // Chrome or Edge set to download PDFs (the setting, the
    // AlwaysOpenPdfExternally policy) reports what the headless shell does: no
    // plugins, no PDF viewer, and the probe's `no_plugins` hint (Chrome 155).
    // Nothing alone, over HTTP/2 and HTTP/3.
    let no_pdf = |visit: &Visit| {
        patch(
            rendered_client(visit),
            json!({"js": {"plugins": 0, "mime_types": 0, "pdf_viewer_enabled": false,
                          "headless_hints": ["no_plugins"]}}),
        )
    };
    let state = AppState::for_tests();
    let tcp = peer(98, 50_098);
    replay_handshake(&state, tcp, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, tcp, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &no_pdf(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(1), Some("clean"))
    );

    let quic_state = AppState::for_tests();
    let mut quic = Visit::start(&quic_state, peer(98, 50_198), CHROME_WINDOWS).await;
    quic.quic_hello = Some(tapped("chrome155_full"));
    quic.tiles_over_h3(&quic.browser_tiles()).await;
    let me = quic.me(Version::HTTP_3, &no_pdf(&quic)).await;
    assert_eq!(me["protocol"], "h3");
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert_eq!(me["action"], "clean");

    // The headless shell shows more: no `window.chrome` and its
    // notification state, under a Windows UA and without webdriver too.
    let shell = patch(
        no_pdf(&visit),
        json!({"js": {"headless_hints": ["no_plugins", "missing_chrome_obj"],
                      "permission_anomaly": true}}),
    );
    let me = visit.me(Version::HTTP_2, &shell).await;
    let mut found = findings(&me["signals"]);
    found.sort();
    assert_eq!(
        found,
        [
            "automation.headless_hint",
            "automation.permission_inconsistency",
            "browser.plugin_surface"
        ],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 8 + 8 + 10);
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn tls_inspecting_proxy_with_a_pdf_policy_is_not_blocked() {
    // Windows Chrome behind a Linux TLS-inspecting proxy: the proxy's SYN and
    // its own ClientHello (no GREASE), and the enterprise policy that opens
    // PDFs externally (no plugins, no PDF viewer), no headless tell alone:
    // one finding names the proxy's two stacks.
    let state = AppState::for_tests();
    let proxied = peer(56, 50_056);
    replay_handshake(&state, proxied, LINUX_CURRENT, 20_000);
    replay_hello(&state, proxied, &firefox158_hello());
    let visit = Visit::start(&state, proxied, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let no_pdf = patch(
        rendered_client(&visit),
        json!({"js": {"plugins": 0, "pdf_viewer_enabled": false, "headless_hints": ["no_plugins"]}}),
    );
    for client in [&no_pdf, &rendered_client(&visit)] {
        let me = visit.me(Version::HTTP_2, client).await;
        assert_eq!(
            findings(&me["signals"]),
            ["network.interception"],
            "{}",
            me["signals"]
        );
        assert_eq!(me["action"], "clean");
    }

    // A GPU-less VDI (WARP) behind the proxy: still one finding for the
    // proxy, and WARP keeps its own 8 beside it. v21, which scores no
    // software renderer, reads the path too.
    let vdi = patch(
        no_pdf,
        json!({"webgl": {"vendor": "Google Inc. (Microsoft)", "renderer": WARP_RENDERER},
               "webgpu": {"adapter": false, "vendor": ""}}),
    );
    let me = visit.me(Version::HTTP_2, &vdi).await;
    let mut found = findings(&me["signals"]);
    found.sort();
    assert_eq!(
        found,
        ["browser.software_gpu", "network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(8), Some("clean")),
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
    let observation = patch(
        probe_observation(&visit),
        json!({"gpu": WARP_RENDERER, "webgpu_vendor": ""}),
    );
    let risk = visit.observation(Version::HTTP_2, &observation).await;
    assert_eq!(
        protocol_codes(&risk["signals"]),
        ["network.interception"],
        "{}",
        risk["signals"]
    );
    assert_eq!(risk["bot_score"], 0, "{}", risk["reasons"]);

    // The worker timed out: undecided, so the proxy is no block modality.
    let slow = patch(vdi, json!({"contexts": {"worker": null}}));
    let me = visit.me(Version::HTTP_2, &slow).await;
    assert!(
        codes(&me["signals"]).contains(&"consistency.os_user_agent".to_owned()),
        "{}",
        me["signals"]
    );
    assert_ne!(me["action"], "block", "score {}", me["score"]);
}

#[tokio::test]
async fn naive_spoof_over_a_tcp_mismatch_counts_the_os_lie_once() {
    // Linux Chrome started with a Windows --user-agent: the header and
    // navigator.userAgent say Windows; navigator.platform, UA-CH, the worker
    // and the SYN say Linux. One lie, seen by the network and by the page: it
    // counts once and challenges.
    let state = AppState::for_tests();
    let peer = peer(49, 50_049);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let mut visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.ch_platform = Some("\"Linux\"");
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let context = json!({"ua": visit.ua, "platform": "Linux x86_64", "languages": ["en-US"],
        "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
    let spoof = patch(
        probe_client(&visit),
        json!({"js": {"platform": "Linux x86_64", "ua_data_platform": "Linux"},
               "webgl": {"renderer": gpu_renderer(false)},
               "contexts": {"reported": true, "main": context, "worker": context}}),
    );
    let me = visit.me(Version::HTTP_2, &spoof).await;
    let found = findings(&me["signals"]);
    for code in ["consistency.os_user_agent", "consistency.platform"] {
        assert!(found.contains(&code.to_owned()), "{found:?}");
    }
    assert!(!found.contains(&"network.tcp_relay".to_owned()));
    assert_eq!(
        (me["score"].as_u64(), me["action"].as_str()),
        (Some(70), Some("challenge"))
    );
    assert_documented(&me["signals"]);

    // Other automation evidence still adds up to a block.
    let headless = patch(
        spoof,
        json!({"webgl": {"renderer": "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"}}),
    );
    let me = visit.me(Version::HTTP_2, &headless).await;
    assert_eq!(
        me["action"], "block",
        "score {} {}",
        me["score"], me["signals"]
    );
}

#[tokio::test]
async fn get_me_reports_an_undecided_os_mismatch() {
    // Before the page's report a relay and a spoofed UA look the same.
    let state = AppState::for_tests();
    let peer = peer(53, 50_053);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let visit = Visit::start(&state, peer, SAFARI).await;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let h2: Value = serde_json::from_slice(&body).unwrap();
    // The h3 handler's own GET /me arm reads no SYN by its UDP port number, and
    // a GET has no /ws SYNs.
    let h3: Value = serde_json::from_slice(&visit.h3(Method::GET, "/me", &[]).await.body).unwrap();
    assert_eq!(h3["protocol"], "h3");
    assert_eq!(
        codes(&h3["signals"]),
        ["coverage.os_fingerprint_missing"],
        "{}",
        h3["signals"]
    );
    for me in [h2, first_paint(&visit)] {
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(50), Some("observe")),
            "{}",
            me["signals"]
        );
        assert_eq!(findings(&me["signals"]), ["consistency.os_user_agent"]);
        assert_documented(&me["signals"]);
    }
}

#[tokio::test]
async fn a_decoy_syn_does_not_stand_for_the_connection() {
    // A Linux client passing as Windows Chrome: its kernel's SYN completes the
    // handshake, then a raw socket sends a Windows-layout SYN with another ISN
    // on the same port, which Linux challenge-ACKs
    // (tests/fixtures/linux612_decoy_syn_cases.jsonl). The ACK named the Linux
    // SYN, so that one is judged.
    let state = AppState::for_tests();
    let peer = peer(58, 50_058);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    replay_syn(&state, peer, WINDOWS_CLASSIC, 7_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["server"]["p0f_label"], "UNIX_OK", "{}", me["server"]);
    assert_eq!(findings(&me["signals"]), ["consistency.os_user_agent"]);
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_reused_port_whose_pure_ack_was_lost_is_judged_by_its_own_syn() {
    // A Linux neighbour on the same public address (CGNAT, a VPN exit)
    // completed a connection from this port; within the sniffer TTL a
    // Windows Chrome visitor gets the port. Its pure ACK is lost on the path
    // (or by the capture), so its ClientHello, ACK set and seq ISN+1, is the
    // first segment that completes its handshake.
    let state = AppState::for_tests();
    let peer = peer(59, 50_059);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    replay_syn(&state, peer, WINDOWS_CLASSIC, 7_000);
    let IpAddr::V4(src) = peer.ip() else {
        unreachable!()
    };
    let hello = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(src.octets(), SERVER_IP.octets(), 116)
        .tcp(peer.port(), 443, 7_001, 1_024)
        .ack(2_001)
        .psh();
    let payload = [0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
    let mut frame = Vec::with_capacity(hello.size(payload.len()));
    hello.write(&mut frame, &payload).unwrap();
    state.fp.ingest_ethernet(&frame, crate::behavior::now_us());
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(me["server"]["p0f_label"], "WINDOWS_OK", "{}", me["server"]);
    assert_eq!(findings(&me["signals"]), Vec::<String>::new());
    // Nor the neighbour's handshake RTT: the hello's gap measures nothing.
    assert_eq!(me["server"]["rtt_ms"], Value::Null, "{}", me["server"]);
}

#[tokio::test]
async fn the_diagnostic_page_is_only_at_its_own_path() {
    for configured in [None, Some("/"), Some("/diagnostics/check")] {
        let mut state = AppState::for_tests();
        state.public_check_path = configured.map(str::to_owned);
        let visit = Visit::without_page(&state, peer(54, 50_155), SAFARI);
        for path in [
            "/",
            "/index.html",
            "/diagnostics/check",
            "/bot-home.html",
            "/public_check.html",
            "/guard/check.html",
        ] {
            let page = configured == Some(if path == "/index.html" { "/" } else { path });
            let want = if page || path == "/" {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            let (status, _, body) = visit.tcp(Method::GET, path, Vec::new()).await;
            let h3 = visit.h3(Method::GET, path, &[]).await;
            for (status, body) in [(status, body), (h3.status, h3.body)] {
                assert_eq!(status, want, "{path} of {configured:?}");
                let text = String::from_utf8(body).unwrap();
                assert_eq!(text.contains("botguard-probe.js"), page, "{path}");
            }
        }
    }
}

#[tokio::test]
async fn the_former_product_page_redirects() {
    let state = AppState::for_tests();
    let visit = Visit::without_page(&state, peer(54, 50_154), SAFARI);
    let path = "/products/botguard.html";
    let (status, headers, _) = visit.tcp(Method::GET, path, Vec::new()).await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers[http::header::LOCATION], "/");
    let h3 = visit.h3(Method::GET, path, &[]).await;
    assert_eq!(h3.status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(h3.location.as_deref(), Some("/"));
}

#[tokio::test]
async fn freebsd_firefox_is_not_a_non_browser() {
    // No stack profile names FreeBSD, so its SYN is not cross-checked: missing
    // evidence, not a non-browser.
    const FIREFOX_FREEBSD: &str =
        "Mozilla/5.0 (X11; FreeBSD amd64; rv:140.0) Gecko/20100101 Firefox/140.0";
    let state = AppState::for_tests();
    let peer = peer(57, 50_057);
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    let visit = Visit::start(&state, peer, FIREFOX_FREEBSD).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let get: Value = serde_json::from_slice(&body).unwrap();
    // 1 is the clean floor of the automation scale.
    assert_eq!(
        (get["score"].as_u64(), get["action"].as_str()),
        (Some(1), Some("clean")),
        "{get}"
    );
    assert_eq!(
        (&get["server"]["base_score"], &get["server"]["final_label"]),
        (&json!(0), &json!("TCP_VALID"))
    );
    assert!(codes(&get["signals"]).contains(&"coverage.os_family_uncertain".to_owned()));
    let client = patch(
        probe_client(&visit),
        json!({"js": {"platform": "FreeBSD amd64", "ua_data_platform": ""}}),
    );
    let post = visit.me(Version::HTTP_2, &client).await;
    assert_eq!(findings(&post["signals"]), Vec::<String>::new(), "{post}");
    assert_eq!(post["action"], "clean");
    // v21 has no non-browser rule for it: both scorers agree.
    let obs = patch(
        probe_observation(&visit),
        json!({"platform": "FreeBSD amd64", "uach": "", "uach_platform": ""}),
    );
    let risk = visit.observation(Version::HTTP_2, &obs).await;
    assert_eq!(risk["final_action"], "allow", "{risk}");
    for me in [&get, &post] {
        assert!(
            !codes(&me["signals"]).contains(&"browser.non_browser_ua".to_owned()),
            "{}",
            me["signals"]
        );
        assert_documented(&me["signals"]);
    }
}

// ---------------------------------------------------------------------------
// Browser-side evidence
// ---------------------------------------------------------------------------

#[tokio::test]
async fn webdriver_is_reported_by_both_scorers_over_both_transports() {
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(50, 50_050), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = patch(
            probe_client(&visit),
            json!({"js": {"webdriver": true, "headless_hints": ["webdriver_flag"]}}),
        );
        let me = visit.me(version, &client).await;
        assert!(
            codes(&me["signals"]).contains(&"automation.webdriver".to_owned()),
            "{version:?}: {}",
            me["signals"]
        );
        assert_ne!(me["action"], "clean");

        let obs = patch(probe_observation(&visit), json!({"webdriver": true}));
        let risk = visit.observation(version, &obs).await;
        assert!(
            codes(&risk["signals"]).contains(&"automation.webdriver".to_owned()),
            "{}",
            risk["signals"]
        );
        assert_ne!(risk["final_action"], "allow");
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn chromedriver_window_globals_are_reported_by_both_scorers_over_both_transports() {
    // Hardened Selenium, navigator.webdriver false, and the probe's token for
    // ChromeDriver 155's window globals.
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(50, 50_052), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = patch(
            probe_client(&visit),
            json!({"js": {"automation_props": ["cdc_win_prop"]}}),
        );
        let me = visit.me(version, &client).await;
        let found = signal(&me, "automation.driver_property");
        assert_eq!(
            found["message"], "Automation driver properties present: cdc_win_prop",
            "{version:?}"
        );
        assert_eq!(found["axis"], "automation");

        let obs = patch(probe_observation(&visit), json!({"automation": true}));
        let risk = visit.observation(version, &obs).await;
        assert!(
            codes(&risk["signals"]).contains(&"automation.driver_property".to_owned()),
            "{}",
            risk["signals"]
        );
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn client_hint_platform_contradicting_the_user_agent_is_a_platform_tell() {
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(51, 50_051), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    visit.ch_platform = Some("\"Linux\""); // a Linux automation host wearing a Windows UA
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert!(
        codes(&risk["signals"]).contains(&"consistency.platform".to_owned()),
        "{}",
        risk["signals"]
    );
    assert_documented(&risk["signals"]);
}

#[tokio::test]
async fn google_chrome_brand_on_an_engine_without_h264_and_aac_is_a_spoofed_brand() {
    // Stealth on a Chromium built without proprietary codecs: the Chrome brand
    // under a Windows UA, and no avc1/mp4a in MediaSource, in the page and in
    // the worker alike (snapshot Chromium 158 reports 010001).
    const STEALTH_BRANDS: &str =
        "\"Google Chrome\";v=\"145\", \"Chromium\";v=\"145\", \"Not:A-Brand\";v=\"99\"";
    let view = |codecs: &str| {
        json!({"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"],
               "hardware_concurrency": 8, "timezone": "Europe/Berlin", "codecs": codecs})
    };
    let contexts = |page: &str, worker: &str| {
        let (main, worker) = (view(page), view(worker));
        json!({"contexts": {"reported": true, "main": main, "worker": worker}})
    };
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(52, 50_052), CHROME_WINDOWS).await;
        visit.sec_ch_ua = Some(STEALTH_BRANDS);
        visit.tiles_over_h3(&visit.browser_tiles()).await;

        let client = patch(probe_client(&visit), contexts("010001", "010001"));
        let me = visit.me(version, &client).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.media_codecs"],
            "{version:?}: {}",
            me["signals"]
        );
        let finding = me["signals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["code"] == "consistency.media_codecs")
            .unwrap();
        assert_eq!(finding["axis"], "automation");
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(15), Some("clean"))
        );
        assert_eq!(me["server"]["chrome_brand"], true);
        assert_documented(&me["signals"]);

        let obs = patch(
            probe_observation(&visit),
            json!({"media_codecs": "010001", "media_codecs_worker": "010001"}),
        );
        let risk = visit.observation(version, &obs).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.media_codecs"],
            "{version:?}: {}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);

        // A page-side wrapper (an extension blocking H.264) leaves the worker
        // at the engine's answer: neither a codec nor a navigator finding.
        let wrapped = patch(probe_client(&visit), contexts("010001", "110101"));
        let me = visit.me(version, &wrapped).await;
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        let obs = patch(probe_observation(&visit), json!({"media_codecs": "010001"}));
        let risk = visit.observation(version, &obs).await;
        assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
    }
}

#[tokio::test]
async fn windows_user_agent_without_windows_fonts_is_a_spoofed_os() {
    // A Linux browser under a Windows UA, platform and UA-CH overridden (what
    // puppeteer-extra-plugin-stealth sends on Linux): none of Segoe UI,
    // Tahoma, Consolas and Lucida Console renders. One client finding in
    // each scorer, on both transports.
    for (n, version) in [(57, Version::HTTP_2), (58, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let missing = json!({"fonts": {"checked": "windows", "present": false}});
        let client = patch(probe_client(&visit), missing.clone());
        let me = visit.me(version, &client).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.os_fonts"],
            "{version:?}: {}",
            me["signals"]
        );
        assert_eq!(signal(&me, "consistency.os_fonts")["axis"], "automation");
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(15), Some("clean"))
        );
        assert_documented(&me["signals"]);
        let obs = patch(probe_observation(&visit), missing);
        let risk = visit.observation(version, &obs).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.os_fonts"],
            "{version:?}: {}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn platform_version_in_another_form_than_chromium_s_is_an_override() {
    // Playwright's Windows preset: platformVersion "10.0" through CDP, the
    // headers' Chromium 145 left alone. One client finding in each scorer, on
    // both transports.
    for (n, version) in [(59, Version::HTTP_2), (60, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let override_ = json!({"uach": "x86:64:10.0:"});
        let client = patch(probe_client(&visit), override_.clone());
        let me = visit.me(version, &client).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.client_hints_js"],
            "{version:?}: {}",
            me["signals"]
        );
        let found = signal(&me, "consistency.client_hints_js");
        assert!(
            found["message"]
                .as_str()
                .unwrap()
                .starts_with("Client hints (JavaScript) report platformVersion 10.0"),
            "{found}"
        );
        assert_eq!(found["axis"], "automation");
        assert_eq!(me["server"]["ch_chromium_major"], 145);
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(20), Some("clean"))
        );
        assert_documented(&me["signals"]);
        // Chrome's own form: nothing.
        let real = patch(probe_client(&visit), json!({"uach": "x86:64:19.0.0:"}));
        let me = visit.me(version, &real).await;
        assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
        let obs = patch(probe_observation(&visit), override_);
        let risk = visit.observation(version, &obs).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.client_hints_js"],
            "{version:?}: {}",
            risk["signals"]
        );
        assert_eq!(risk["contradiction_score"], 20);
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn webgpu_adapter_across_the_apple_boundary_is_a_spoofed_gpu() {
    // Alone (no SYN), on both transports: one client finding, not a verdict.
    for (n, version) in [(54, Version::HTTP_2), (55, Version::HTTP_3)] {
        let state = AppState::for_tests();
        let visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = patch(probe_client(&visit), json!({"webgpu": {"vendor": "apple"}}));
        let me = visit.me(version, &client).await;
        assert_eq!(
            findings(&me["signals"]),
            ["consistency.gpu_api"],
            "{version:?}: {}",
            me["signals"]
        );
        assert_eq!(signal(&me, "consistency.gpu_api")["axis"], "automation");
        assert_eq!(
            (me["score"].as_u64(), me["action"].as_str()),
            (Some(15), Some("clean"))
        );
        assert_documented(&me["signals"]);
        let obs = patch(probe_observation(&visit), json!({"webgpu_vendor": "apple"}));
        let risk = visit.observation(version, &obs).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["consistency.gpu_api"],
            "{version:?}: {}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);
    }

    // A Mac-hosted kit presenting Windows: macOS SYN, Win32 in page and
    // worker, WebGL renamed to an NVIDIA Direct3D GPU. Without the adapter it
    // reads as a TCP relay in front of a real browser.
    let state = AppState::for_tests();
    let peer = peer(56, 50_056);
    replay_handshake(&state, peer, Stack::Darwin, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let view = json!({"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"],
                      "hardware_concurrency": 8, "timezone": "Europe/Berlin", "codecs": "110101"});
    let kit = patch(
        probe_client(&visit),
        json!({"contexts": {"reported": true, "main": view.clone(), "worker": view}}),
    );
    let me = visit.me(Version::HTTP_2, &kit).await;
    assert_eq!(me["server"]["p0f_label"], "DARWIN_OK");
    assert_eq!(
        findings(&me["signals"]),
        ["network.tcp_relay"],
        "{}",
        me["signals"]
    );
    let kit = patch(kit, json!({"webgpu": {"vendor": "apple"}}));
    let me = visit.me(Version::HTTP_2, &kit).await;
    let found = findings(&me["signals"]);
    assert!(
        found.contains(&"consistency.gpu_api".to_owned()),
        "{found:?}"
    );
    assert!(
        found.contains(&"consistency.os_user_agent".to_owned()),
        "{found:?}"
    );
    assert_eq!(me["action"], "block", "{}", me["signals"]);
    assert_eq!(me["anonymity"], 0);
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn unreadable_probe_body_still_gets_the_server_side_verdict() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(52, 50_052), CHROME_WINDOWS).await;
    visit.tiles_over_tcp(&visit.browser_tiles()).await;
    let me = visit
        .post(Version::HTTP_2, "/me", b"{\"ua\": truncat".to_vec())
        .await;
    assert_eq!(me["client_seen"], false);
    assert!(
        codes(&me["signals"]).contains(&"protocol.http3".to_owned()),
        "{}",
        me["signals"]
    );
}

// ---------------------------------------------------------------------------
// Capture health (operator surface)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn debug_endpoint_is_forbidden_without_the_token_over_both_transports() {
    let state = AppState::for_tests();
    let visit = Visit::start(&state, peer(53, 50_053), CHROME_WINDOWS).await;
    for path in ["/api/fp/debug", "/api/fp/debug?token=not-the-token"] {
        let (status, _, body) = visit.tcp(Method::GET, path, Vec::new()).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::FORBIDDEN, &b"debug disabled"[..])
        );
        let reply = visit.h3(Method::GET, path, &[]).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} over h3");
        assert_eq!(reply.body, b"debug disabled");
        assert_eq!(reply.cache_control, "no-store");
    }
}

#[tokio::test]
async fn tcp_me_coverage_counts_only_the_connections_own_syn() {
    let state = AppState::for_tests();
    let peer = peer(54, 50_054);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_400);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    // No client signals: not counted.
    visit
        .post(Version::HTTP_2, "/me", b"{\"ua\": truncat".to_vec())
        .await;
    assert_eq!(state.fp.tcp_me_counts(), (1, 1));

    // A /ws sibling's SYN stands in for the verdict, but this connection's
    // own SYN was not captured.
    let visit = visit_with_websocket_syns(CHROME_LINUX, LINUX_CURRENT).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["fp_exact"], true, "{}", me["server"]);
    assert_eq!(visit.state.fp.tcp_me_counts(), (1, 0));
}

// ---------------------------------------------------------------------------
// A page whose probe never reports
// ---------------------------------------------------------------------------

/// The `page_verdict` lines of the pages due `secs` from now.
fn unreported_after(state: &AppState, secs: u64) -> Vec<String> {
    let now = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    crate::web_service::log_unreported_pages(state, now)
}

/// The `key=value` fields of a `page_verdict` line; its codes are documented.
fn page_fields(line: &str) -> std::collections::HashMap<&str, &str> {
    let rest = line
        .strip_prefix("page_verdict ")
        .expect("a page_verdict line");
    let fields: std::collections::HashMap<&str, &str> = rest
        .split(' ')
        .filter_map(|kv| kv.split_once('='))
        .collect();
    let openapi = include_str!("../static-web/openapi.json");
    for code in fields["codes"].split(',').filter(|c| !c.is_empty()) {
        assert!(
            openapi.contains(&format!("`{code}`")),
            "openapi.json misses {code}"
        );
    }
    fields
}

/// The pages' lines by their SYN label.
fn by_label(lines: &[String]) -> std::collections::HashMap<String, String> {
    lines
        .iter()
        .map(|line| (page_fields(line)["label"].to_owned(), line.clone()))
        .collect()
}

#[tokio::test]
async fn a_scanner_that_never_runs_the_probe_gets_a_server_only_verdict() {
    // A URL scanner: a Linux SYN, a hello without GREASE or ALPN (Python's
    // OpenSSL here), so HTTP/1.1, under a Windows Chrome UA, a page whose
    // decoys loaded and whose verdict was never asked for.
    let state = AppState::for_tests();
    let peer = peer(91, 50_091);
    replay_handshake(&state, peer, LINUX_CURRENT, 23_000);
    replay_hello(&state, peer, &python313_hello());
    let visit = Visit::start_as(&state, peer, CHROME_WINDOWS, Version::HTTP_11).await;
    let tiles = visit.browser_tiles();
    visit.tiles_over_tcp(&tiles).await;
    assert!(unreported_after(&state, 29).is_empty());
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    let f = page_fields(line);
    assert_eq!(
        (
            f["ip_prefix"],
            f["label"],
            f["proto"],
            f["ja4"],
            f["prefetch"]
        ),
        ("198.51.100.0/24", "UNIX_OK", "h1", "exact", "0"),
        "{line}"
    );
    assert_eq!(
        f["codes"],
        "consistency.os_user_agent,protocol.tls_fingerprint,behavior.page_without_probe"
    );
    // 50 (the undecided SYN) + 30 (another stack's hello), no 8 beside
    // transport findings alone: one modality, so the block is a challenge.
    assert_eq!(
        (f["score"], f["action"], f["mods"], f["gated"]),
        ("80", "challenge", "net:80", "1"),
        "{line}"
    );
    let required = visit.required_tiles().len();
    assert_eq!(f["hp"], format!("{required}/{required}"));
    assert!(!line.contains(&peer.ip().to_string()), "{line}");
    // Taken once; a report after all counts as late.
    assert!(unreported_after(&state, 60).is_empty());
    visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!(state.fp.page_counts(), [1, 0, 1, 1]);
}

#[tokio::test]
async fn a_page_that_reports_gets_no_server_only_verdict() {
    let state = AppState::for_tests();
    // `/me` over either transport, or the v21 observation alone.
    let h2 = Visit::start(&state, peer(92, 50_092), CHROME_WINDOWS).await;
    h2.me(Version::HTTP_2, &probe_client(&h2)).await;
    let h3 = Visit::start(&state, peer(93, 50_093), CHROME_WINDOWS).await;
    h3.me(Version::HTTP_3, &probe_client(&h3)).await;
    for (n, version) in [(94, Version::HTTP_3), (101, Version::HTTP_2)] {
        let v21 = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        v21.observation(version, &probe_observation(&v21)).await;
    }
    // From another address than the page's (IPv4 to IPv6): the page still
    // reported.
    let page = Visit::start(&state, peer(95, 50_095), CHROME_WINDOWS).await;
    let moved = Visit {
        peer: peer6(95, 50_095),
        ..page
    };
    moved.me(Version::HTTP_2, &probe_client(&moved)).await;
    assert!(unreported_after(&state, 30).is_empty());
    assert_eq!(state.fp.page_counts(), [5, 0, 0, 0]);
}

#[tokio::test]
async fn a_tab_closed_at_once_scores_only_the_servers_own_evidence() {
    let state = AppState::for_tests();
    // Windows Chrome with its own SYN and hello, closed before any decoy.
    let chrome = peer(96, 50_096);
    replay_handshake(&state, chrome, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, chrome, &chrome155_hello());
    Visit::start(&state, chrome, CHROME_WINDOWS).await;
    // Safari behind a relay (a VPN app's proxy, Private Relay): a Linux SYN
    // and Safari's own hello.
    let relay = peer(97, 50_097);
    replay_handshake(&state, relay, LINUX_CURRENT, 23_000);
    replay_hello(&state, relay, &safari264_hello());
    Visit::start(&state, relay, SAFARI).await;
    // A tool that says it is one.
    let curl = peer(98, 50_098);
    replay_handshake(&state, curl, Stack::Darwin, 23_000);
    Visit::start(&state, curl, CURL).await;
    let lines = by_label(&unreported_after(&state, 30));
    let fields = |label: &str| {
        let f = page_fields(&lines[label]);
        (
            f["score"].to_owned(),
            f["action"].to_owned(),
            f["codes"].to_owned(),
        )
    };
    assert_eq!(
        fields("WINDOWS_OK"),
        (
            "1".into(),
            "clean".into(),
            "behavior.page_without_probe".into()
        )
    );
    assert_eq!(
        fields("UNIX_OK"),
        (
            "50".into(),
            "observe".into(),
            "consistency.os_user_agent,behavior.page_without_probe".into()
        )
    );
    assert_eq!(
        fields("DARWIN_OK"),
        (
            "26".into(),
            "observe".into(),
            "browser.non_browser_ua,behavior.page_without_probe".into()
        )
    );
}

#[tokio::test]
async fn a_prefetched_page_owes_no_report() {
    // Chrome's prerender of a speculation rule or the omnibox's top hit: the
    // page runs only once the visitor goes to it.
    let state = AppState::for_tests();
    let peer = peer(99, 50_099);
    replay_handshake(&state, peer, LINUX_CURRENT, 23_000);
    replay_hello(&state, peer, &python313_hello());
    let mut req = Request::builder()
        .uri(format!("https://{HOST}/"))
        .version(Version::HTTP_11)
        .header(header::HOST, HOST)
        .header(header::USER_AGENT, CHROME_WINDOWS)
        .header(
            "sec-ch-ua",
            "\"Chromium\";v=\"145\", \"Not:A-Brand\";v=\"99\"",
        )
        .header("sec-ch-ua-mobile", "?0")
        .header("sec-ch-ua-platform", "\"Windows\"")
        .header("sec-purpose", "prefetch;prerender")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    let res = build_app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let lines = unreported_after(&state, 30);
    let f = page_fields(&lines[0]);
    assert_eq!(
        (f["prefetch"], f["score"], f["codes"]),
        (
            "1",
            "80",
            "consistency.os_user_agent,protocol.tls_fingerprint"
        ),
        "{}",
        lines[0]
    );
}

#[tokio::test]
async fn a_page_no_probe_can_run_in_is_not_watched() {
    // An uptime monitor's HEAD and an agent's markdown copy of the page.
    let state = AppState::for_tests();
    for (method, accept) in [(Method::HEAD, "text/html"), (Method::GET, "text/markdown")] {
        let mut req = Request::builder()
            .method(method.clone())
            .uri(format!("https://{HOST}/"))
            .version(Version::HTTP_11)
            .header(header::HOST, HOST)
            .header(header::USER_AGENT, CHROME_WINDOWS)
            .header(header::ACCEPT, accept)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer(103, 50_103)));
        let res = build_app(state.clone()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{method}");
        let content_type = res.headers()[header::CONTENT_TYPE].to_str().unwrap();
        assert!(content_type.starts_with(accept), "{method}: {content_type}");
    }
    assert!(unreported_after(&state, 30).is_empty());
    assert_eq!(state.fp.page_counts(), [0, 0, 0, 0]);
}

#[tokio::test]
async fn a_client_refusing_every_encoding_still_gets_the_plain_answer() {
    let app = build_app(AppState::for_tests());
    let get = |path: &str, name: header::HeaderName, value: HeaderValue| {
        let mut req = Request::builder()
            .uri(format!("https://{HOST}{path}"))
            .header(name, value)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer(106, 50_106)));
        app.clone().oneshot(req)
    };
    for path in ["/guard/finish.js", "/me"] {
        let refuse_all = HeaderValue::from_static("identity;q=0");
        let res = get(path, header::ACCEPT_ENCODING, refuse_all)
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
    }
    // A revalidated asset stays cacheable.
    let gzip = HeaderValue::from_static("gzip");
    let res = get("/guard/finish.js", header::ACCEPT_ENCODING, gzip)
        .await
        .unwrap();
    assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
    let etag = res.headers()[header::ETAG].clone();
    let res = get("/guard/finish.js", header::IF_NONE_MATCH, etag)
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "public, max-age=3600");
}

#[tokio::test]
async fn a_refused_report_leaves_the_server_only_verdict() {
    // A live `/me` naming the page's token from another address is refused
    // (410) and logged nowhere, over either transport: the page still gets
    // its server-only verdict, and no late report is counted.
    let state = AppState::for_tests();
    let page = Visit::start(&state, peer(104, 50_104), CHROME_WINDOWS).await;
    let live = patch(probe_client(&page), json!({"live": true}))
        .to_string()
        .into_bytes();
    let elsewhere = Visit {
        peer: peer(105, 50_105),
        ..page
    };
    let (status, _, _) = elsewhere
        .tcp_as(Version::HTTP_2, Method::POST, "/me", live.clone())
        .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        elsewhere.h3(Method::POST, "/me", &live).await.status,
        StatusCode::GONE
    );
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(state.fp.page_counts(), [1, 0, 1, 0]);
}

#[tokio::test]
async fn an_http3_page_is_watched_too() {
    // curl's QUIC stack under a Chrome UA loads the page over HTTP/3 and
    // never reports; its TCP page reported. A transport finding alone: no 8.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(100, 50_100), CHROME_WINDOWS).await;
    visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    visit.quic_hello = Some(tapped("curl8.14_openssl3.5"));
    let page = visit.h3(Method::GET, "/", &[]).await;
    assert_eq!(page.status, StatusCode::OK);
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let f = page_fields(&lines[0]);
    assert_eq!(
        (f["proto"], f["score"], f["codes"]),
        (
            "h3",
            "30",
            "protocol.quic_fingerprint,behavior.page_without_probe"
        ),
        "{}",
        lines[0]
    );
    assert_eq!(state.fp.page_counts(), [2, 0, 1, 0]);
}

// ---------------------------------------------------------------------------
// The page request's own Fetch-Metadata
// ---------------------------------------------------------------------------

/// The scanner page asked for with exactly `headers`, over HTTP/2 or, through
/// the h3 dispatcher, HTTP/3.
async fn page_with(state: &AppState, peer: SocketAddr, version: Version, headers: &[(&str, &str)]) {
    let mut builder = Request::builder()
        .uri(format!("https://{HOST}/"))
        .version(version);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    if version == Version::HTTP_3 {
        let reply = h3_server::route(state, &builder.body(()).unwrap(), peer, &[]).await;
        assert_eq!(reply.status, StatusCode::OK);
        return;
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    let res = build_app(state.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_page_request_without_a_browser_s_fetch_metadata_is_judged() {
    // Windows Chrome's own SYN and hello, its client hints and languages:
    // only the page request's Fetch-Metadata differs, as when a client sends
    // headers copied from Chrome without the ones the browser adds itself.
    // Which reason each shape gets: `web_service`'s
    // `page_fetch_metadata_is_judged_where_every_browser_agrees`.
    let state = AppState::for_tests();
    let chrome = [
        (header::USER_AGENT.as_str(), CHROME_WINDOWS),
        (
            "sec-ch-ua",
            "\"Chromium\";v=\"145\", \"Not:A-Brand\";v=\"99\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("accept-language", "en-US,en;q=0.9"),
    ];
    let fetch = [
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
    ];
    let cases: [(u8, Vec<(&str, &str)>, bool); 5] = [
        // python-requests, Go, curl: no Fetch-Metadata.
        (150, vec![], true),
        // Node's fetch: a lone Sec-Fetch-Mode.
        (151, vec![("sec-fetch-mode", "cors")], true),
        // A fetch's tuple beside Sec-Fetch-User.
        (
            152,
            [&fetch[..], &[("sec-fetch-user", "?1")]].concat(),
            true,
        ),
        // A typed navigation (curl_cffi's too), and a page's or an
        // extension's fetch of the page: browsers send them all.
        (
            153,
            vec![
                ("sec-fetch-site", "none"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?1"),
            ],
            false,
        ),
        (154, fetch.to_vec(), false),
    ];
    for (n, sec_fetch, _) in &cases {
        let peer = peer(*n, 50_000 + u16::from(*n));
        replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
        replay_hello(&state, peer, &chrome155_hello());
        let headers = [&chrome[..], &sec_fetch[..]].concat();
        page_with(&state, peer, Version::HTTP_2, &headers).await;
    }
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), cases.len(), "{lines:?}");
    let judged = lines
        .iter()
        .filter(|line| {
            let f = page_fields(line);
            let judged = f["codes"].contains("protocol.fetch_metadata");
            // Beside the missing report it is automation evidence of the
            // server's own: 10 + 8.
            let (codes, score) = if judged {
                ("protocol.fetch_metadata,behavior.page_without_probe", "18")
            } else {
                ("behavior.page_without_probe", "1")
            };
            assert_eq!((f["codes"], f["score"]), (codes, score), "{line}");
            judged
        })
        .count();
    assert_eq!(judged, cases.iter().filter(|c| c.2).count(), "{lines:?}");

    // Not judged: Safari (WebKit is not judged), an app's WebView, a
    // prefetch (`a_prefetched_page_owes_no_report`).
    let state = AppState::for_tests();
    const WEBVIEW: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
    for (n, ua) in [(155, SAFARI), (156, WEBVIEW)] {
        let peer = peer(n, 50_000 + u16::from(n));
        page_with(
            &state,
            peer,
            Version::HTTP_2,
            &[(header::USER_AGENT.as_str(), ua)],
        )
        .await;
    }
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert!(
            !page_fields(line)["codes"].contains("protocol.fetch_metadata"),
            "{line}"
        );
    }

    // python-requests under a Windows Chrome UA, without client hints: a
    // Linux SYN and Python's hello, so HTTP/1.1, and no Fetch-Metadata.
    let state = AppState::for_tests();
    let requests = peer(158, 50_158);
    replay_handshake(&state, requests, LINUX_CURRENT, 23_000);
    replay_hello(&state, requests, &python313_hello());
    let headers = [
        (header::USER_AGENT.as_str(), CHROME_WINDOWS),
        ("host", HOST),
    ];
    page_with(&state, requests, Version::HTTP_11, &headers).await;
    let lines = unreported_after(&state, 30);
    let f = page_fields(&lines[0]);
    // Its stacks and missing client hints put it at the cap already: the
    // finding is listed, one modality still, so a challenge.
    assert_eq!(
        (f["score"], f["action"], f["codes"], f["gated"]),
        (
            "100",
            "challenge",
            "consistency.os_user_agent,protocol.tls_fingerprint,protocol.fetch_metadata,\
             consistency.client_hints,behavior.page_without_probe",
            "1"
        ),
        "{}",
        lines[0]
    );

    // The same client under a Linux Firefox UA, which no client hint or SYN
    // contradicts: its hello alone is 30, a transport finding with no 8 beside
    // it; with the missing tuple it is 30 + 10 + 8.
    let state = AppState::for_tests();
    let requests = peer(159, 50_159);
    replay_handshake(&state, requests, LINUX_CURRENT, 23_000);
    replay_hello(&state, requests, &python313_hello());
    let headers = [(header::USER_AGENT.as_str(), FIREFOX_LINUX), ("host", HOST)];
    page_with(&state, requests, Version::HTTP_11, &headers).await;
    let lines = unreported_after(&state, 30);
    let f = page_fields(&lines[0]);
    assert_eq!(
        (f["score"], f["action"], f["codes"]),
        (
            "48",
            "observe",
            "protocol.tls_fingerprint,protocol.fetch_metadata,behavior.page_without_probe"
        ),
        "{}",
        lines[0]
    );

    // The HTTP/3 page arm judges it too.
    let state = AppState::for_tests();
    page_with(&state, peer(157, 50_157), Version::HTTP_3, &chrome).await;
    let lines = unreported_after(&state, 30);
    assert_eq!(lines.len(), 1, "{lines:?}");
    let f = page_fields(&lines[0]);
    assert_eq!(f["proto"], "h3");
    assert!(
        f["codes"].contains("protocol.fetch_metadata"),
        "{}",
        lines[0]
    );
}

// ---------------------------------------------------------------------------
// Real sockets: the active app-layer RTT probe end to end
// ---------------------------------------------------------------------------

/// Serve the full router on a loopback port with real peer addresses.
async fn serve_loopback(state: &AppState) -> SocketAddr {
    serve_loopback_app(build_app(state.clone())).await
}

/// [`serve_loopback`], every connection seen as coming from `ip` (its real
/// port kept): a public client address over loopback.
async fn serve_loopback_as(state: &AppState, ip: IpAddr) -> SocketAddr {
    let app = build_app(state.clone()).layer(axum::middleware::map_request(
        move |mut req: Request<Body>| async move {
            if let Some(ConnectInfo(peer)) =
                req.extensions_mut().get_mut::<ConnectInfo<SocketAddr>>()
            {
                peer.set_ip(ip);
            }
            req
        },
    ));
    serve_loopback_app(app).await
}

async fn serve_loopback_app(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

/// A browser-side WebSocket for `/ws`: RFC 6455 framing over a plain socket,
/// answering every challenge with `SHA-256(nonce)` after `path_delay` — the
/// extra round trip a distant client (or a relay) adds.
async fn ws_rtt_session(
    server: SocketAddr,
    token: &str,
    path_delay: std::time::Duration,
) -> Option<Value> {
    ws_rtt_session_from(server, token, path_delay, |_| {}).await
}

/// [`ws_rtt_session`], calling `on_connect` with the client end of the TCP
/// connection before the upgrade, where the sniffer would have seen its SYN.
async fn ws_rtt_session_from(
    server: SocketAddr,
    token: &str,
    path_delay: std::time::Duration,
    on_connect: impl Fn(SocketAddr),
) -> Option<Value> {
    let (complete, _) =
        ws_session(server, token, WsClient::browser(path_delay), on_connect).await?;
    Some(complete)
}

/// Well past the lag the gate tests' store tolerates (`SECOND`).
const STALL: std::time::Duration = std::time::Duration::from_millis(1500);

/// How a test `/ws` client behaves.
#[derive(Clone, Copy)]
struct WsClient {
    /// How long after its challenge arrived each reply leaves.
    path_delay: std::time::Duration,
    /// How long after its ping arrived each pong leaves; `None`: never.
    pong_delay: Option<std::time::Duration>,
    /// Milliseconds added to the `i`-th pong: a path's jitter between the
    /// reply and its ping.
    pong_extra: [u64; 6],
    /// Bit `i` set: the reply to challenge `i` leaves after blocking the
    /// test's runtime, the server's too, for `stall`.
    stalls: u8,
    /// The ready frame leaves after such a stall.
    stall_ready: bool,
    /// How long each stall blocks the runtime.
    stall: std::time::Duration,
    /// The ready frame leaves this much later, without a stall: a page that
    /// sends it late.
    ready_delay: std::time::Duration,
    ua: &'static str,
    /// TCP_NODELAY, as Chrome and Firefox set it.
    nodelay: bool,
}

impl WsClient {
    /// A browser whose network stack and page sit `path_delay` away.
    fn browser(path_delay: std::time::Duration) -> Self {
        WsClient {
            path_delay,
            pong_delay: Some(path_delay),
            pong_extra: [0; 6],
            stalls: 0,
            stall_ready: false,
            stall: STALL,
            ready_delay: std::time::Duration::ZERO,
            ua: CHROME_WINDOWS,
            nodelay: true,
        }
    }
}

/// One `/ws` connection as `client`: returns the server's `complete` frame
/// and how many pings the server sent. Replies and pongs leave in the order
/// they fall due.
async fn ws_session(
    server: SocketAddr,
    token: &str,
    client: WsClient,
    on_connect: impl Fn(SocketAddr),
) -> Option<(Value, usize)> {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;

    async fn read_frame(s: &mut tokio::net::tcp::OwnedReadHalf) -> Option<(u8, Vec<u8>)> {
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await.ok()?;
        let len = match head[1] & 0x7f {
            126 => {
                let mut ext = [0u8; 2];
                s.read_exact(&mut ext).await.ok()?;
                u16::from_be_bytes(ext) as usize
            }
            127 => return None,
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.ok()?;
        Some((head[0] & 0x0f, payload))
    }
    /// A masked client frame (FIN set) of `opcode`, under 126 bytes.
    fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    }

    let s = tokio::net::TcpStream::connect(server).await.unwrap();
    s.set_nodelay(client.nodelay).unwrap();
    on_connect(s.local_addr().unwrap());
    let (mut rd, mut wr) = s.into_split();
    let upgrade = format!(
        "GET /ws?token={token} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {}\r\n\
         Origin: https://{HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        client.ua
    );
    wr.write_all(upgrade.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        rd.read_exact(&mut byte).await.ok()?;
        response.push(byte[0]);
    }
    if !response.starts_with(b"HTTP/1.1 101") {
        return None;
    }
    if client.stall_ready {
        // Once the server's lag clock runs: its first connection starts it.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        std::thread::sleep(client.stall);
    }
    tokio::time::sleep(client.ready_delay).await;
    wr.write_all(&frame(1, br#"{"type":"ready"}"#)).await.ok()?;

    // Frames with their arrival times, read apart so a write never cuts a
    // read short.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let reader = tokio::spawn(async move {
        while let Some(f) = read_frame(&mut rd).await {
            if tx.send((f, Instant::now())).is_err() {
                break;
            }
        }
    });
    let _stop = AbortOnDrop(reader);
    // Writes by (due, order of arrival), each after a stall or not.
    let mut due: BTreeMap<(Instant, usize), (Vec<u8>, bool)> = BTreeMap::new();
    let (mut arrived, mut pings) = (0, 0);
    loop {
        let next = due.keys().next().map(|(at, _)| *at);
        let wake = next.unwrap_or_else(|| Instant::now() + std::time::Duration::from_secs(60));
        tokio::select! {
            biased;
            _ = tokio::time::sleep_until(wake), if next.is_some() => {
                let (_, (bytes, stall)) = due.pop_first()?;
                if stall {
                    std::thread::sleep(client.stall);
                }
                wr.write_all(&bytes).await.ok()?;
            }
            got = rx.recv() => {
                let ((opcode, payload), at) = got?;
                arrived += 1;
                match opcode {
                    0x9 => {
                        let extra = client.pong_extra.get(pings).copied().unwrap_or(0);
                        pings += 1;
                        if let Some(delay) = client.pong_delay {
                            let delay = delay + std::time::Duration::from_millis(extra);
                            due.insert((at + delay, arrived), (frame(0xA, &payload), false));
                        }
                    }
                    0x1 => {
                        let f: Value = serde_json::from_slice(&payload).ok()?;
                        match f["type"].as_str()? {
                            "complete" => return Some((f, pings)),
                            "challenge" => {
                                let nonce = f["nonce"].as_str()?.as_bytes();
                                let digest = hex::encode(Sha256::digest(nonce));
                                let reply = json!({"type": "response", "seq": f["seq"], "digest": digest});
                                let bytes = frame(1, reply.to_string().as_bytes());
                                let stall = (client.stalls >> f["seq"].as_u64()?) & 1 == 1;
                                due.insert((at + client.path_delay, arrived), (bytes, stall));
                            }
                            _ => return None,
                        }
                    }
                    _ => return None,
                }
            }
        }
    }
}

/// Aborts a spawned task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[tokio::test]
async fn active_rtt_over_three_real_websockets_measures_the_added_path_delay() {
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .user_agent(CHROME_WINDOWS)
        .build()
        .unwrap();
    let page = http
        .get(format!("http://{server}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let token = page
        .split("/h/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_owned();

    let delay = std::time::Duration::from_millis(20);
    // Concurrent, like the probe: three independent TCP connections.
    let (a, b, c) = tokio::join!(
        ws_rtt_session(server, &token, delay),
        ws_rtt_session(server, &token, delay),
        ws_rtt_session(server, &token, delay),
    );
    let sessions = [a, b, c];
    // Each connection is told how many distinct connections the batch holds.
    let mut seen: Vec<u64> = sessions
        .iter()
        .map(|s| {
            s.as_ref().expect("session completes")["connections"]
                .as_u64()
                .unwrap()
        })
        .collect();
    seen.sort_unstable();
    assert_eq!(seen, [1, 2, 3]);

    let client =
        json!({"ua": CHROME_WINDOWS, "hp_token": token, "js": {"reported": true, "plugins": 5}});
    let me: Value = http
        .post(format!("http://{server}/me"))
        .header("content-type", "application/json")
        .body(client.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s = &me["server"];
    assert_eq!(s["ws_rtt_valid"], true, "{s}");
    assert_eq!(s["ws_rtt_connections"], 3);
    let rtt = s["ws_rtt_ms"].as_f64().unwrap();
    // Loopback adds well under a millisecond on top of the simulated path.
    assert!((20.0..30.0).contains(&rtt), "measured app RTT {rtt} ms");
}

/// Karn's rule end to end: one of the page's three `/ws` connections had its
/// SYN-ACK resent, so its ACK came a retransmission timeout late and the
/// acceptor voided that RTT (`stack_fp::KarnGate`); the other two reach `/me`
/// as a pair instead of no TCP baseline at all.
#[tokio::test]
async fn a_karn_voided_websocket_handshake_leaves_the_other_two_as_a_pair() {
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .user_agent(CHROME_WINDOWS)
        .build()
        .unwrap();
    let page = http
        .get(format!("http://{server}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let token = page.split("/h/").nth(1).unwrap().split('/').next().unwrap();
    let st = &state;
    let handshake = |rtt_us: u64| {
        move |client: SocketAddr| replay_handshake(st, client, WINDOWS_CLASSIC, rtt_us)
    };
    let resent = |client: SocketAddr| {
        replay_handshake(st, client, WINDOWS_CLASSIC, 1_214_000);
        st.fp.void_rtt(client.ip(), client.port());
    };
    let zero = std::time::Duration::ZERO;
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, token, zero, handshake(230_000)),
        ws_rtt_session_from(server, token, zero, resent),
        ws_rtt_session_from(server, token, zero, handshake(214_000)),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    let client =
        json!({"ua": CHROME_WINDOWS, "hp_token": token, "js": {"reported": true, "plugins": 5}});
    let me: Value = http
        .post(format!("http://{server}/me"))
        .header("content-type", "application/json")
        .body(client.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s = &me["server"];
    assert_eq!(s["ws_rtt_valid"], true, "{s}");
    assert_eq!(s["ws_tcp_rtt_ms"], Value::Null, "{s}");
    assert_eq!(s["ws_tcp_pair_ms"], json!([214.0, 230.0]), "{s}");
}

/// Lost VPN evidence over HTTP/3, end to end: a page behind a VPN (MSS 1280)
/// hidden before it asked for its verdict asks after its `/ws` batch's sniffer
/// copies aged out, and over HTTP/3, which has no handshake of its own, loses
/// the VPN's SYN and handshake RTT; over HTTP/2 a connection kept open as long
/// does too. The probe measures again first: the page's second batch is
/// accepted once, and brings them back to `/me` and v21.
#[tokio::test]
async fn a_page_held_past_the_sniffer_window_measures_again_and_keeps_its_syn() {
    const VPN: Stack = Stack::Windows {
        window: 65535,
        mss: 1280,
    };
    let mut state = AppState::for_tests();
    state.app_rtt = std::sync::Arc::new(crate::ws_rtt::AppRttStore::with_lag_max(SECOND));
    let server = serve_loopback(&state).await;
    let visit = Visit::start(
        &state,
        SocketAddr::from(([127, 0, 0, 1], 50_095)),
        CHROME_WINDOWS,
    )
    .await;
    let st = &state;
    let token = visit.token.as_str();
    let browser = WsClient::browser(std::time::Duration::from_millis(5));
    let session = || {
        ws_session(server, token, browser, |c| {
            replay_handshake(st, c, VPN, 172_000)
        })
    };
    let batch = || async {
        let (a, b, c) = tokio::join!(session(), session(), session());
        let mut counts: Vec<u64> = [a, b, c]
            .map(|s| s.map_or(0, |(done, _)| done["connections"].as_u64().unwrap()))
            .to_vec();
        counts.sort_unstable();
        counts
    };
    let syn = |s: &Value| {
        (
            s["fp_exact"].as_bool().unwrap(),
            s["mtu_reduced"].as_bool().unwrap(),
            s["ws_tcp_rtt_ms"].as_f64(),
        )
    };
    // `/me`, and the MSS v21 read from the same batch
    // (`apply_app_rtt_observed`).
    async fn verdicts_mss(visit: &Visit, version: Version) -> (Value, Value) {
        let me = visit.me(version, &probe_client(visit)).await;
        assert_documented(&me["signals"]);
        let body = probe_observation(visit).to_string().into_bytes();
        let obs = visit.post(version, "/api/fp/observation", body).await;
        assert_documented(&obs["risk"]["signals"]);
        (me, obs["network_fp"]["components"]["mss"].clone())
    }
    let with_syn = (true, true, Some(172.0));
    assert_eq!(batch().await, [1, 2, 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, mss) = verdicts_mss(&visit, version).await;
        assert_eq!(syn(&me["server"]), with_syn, "{}", me["server"]);
        assert_eq!(me["server"]["p0f_label"], "WINDOWS_VPN");
        assert_eq!(mss, 1280);
    }

    // Shown 100 s later: the copies are gone, the JS and ping RTTs stay.
    state.app_rtt.age(token, 100);
    state.app_rtt.sweep(&state.fp);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, mss) = verdicts_mss(&visit, version).await;
        let s = &me["server"];
        assert_eq!(syn(s), (false, false, None), "{s}");
        assert_eq!(
            (&s["ws_rtt_valid"], &s["ws_ping"]),
            (&json!(true), &json!("nobase"))
        );
        assert_eq!(mss, Value::Null);
    }

    // Measured again: once.
    assert_eq!(batch().await, [1, 2, 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, mss) = verdicts_mss(&visit, version).await;
        let s = &me["server"];
        assert_eq!(syn(s), with_syn, "{s}");
        assert_eq!(
            (&s["p0f_label"], &s["ws_ping"]),
            (&json!("WINDOWS_VPN"), &json!("near"))
        );
        assert_eq!(mss, 1280);
    }
    state.app_rtt.age(token, 100);
    assert_eq!(batch().await, [0, 0, 0]);
}

// ---------------------------------------------------------------------------
// The WebSocket ping: the browser's network stack answers it without page
// script, so its round trip caps the JS one the app-RTT rule compares.
// ---------------------------------------------------------------------------

/// One page load from 127.0.0.1 whose `i`-th `/ws` connection replays a
/// `handshakes_ms[i]` handshake and behaves as `clients[i]`. The store drops
/// pongs read after a tick `lag_max` late: 1 s keeps the suite's own load
/// out of the tests that do not test the gate. Returns the visit and the
/// pings each connection saw.
async fn pinged_page(
    lag_max: std::time::Duration,
    handshakes_ms: [u64; 3],
    clients: [WsClient; 3],
) -> (Visit, [usize; 3]) {
    ws_page(lag_max, handshakes_ms, clients, false).await
}

/// [`pinged_page`]; `first_alone`: the first connection's rounds end before
/// the other two open, so its client's stalls (`WsClient::stalls`) hold no
/// other connection's reads.
async fn ws_page(
    lag_max: std::time::Duration,
    handshakes_ms: [u64; 3],
    clients: [WsClient; 3],
    first_alone: bool,
) -> (Visit, [usize; 3]) {
    let mut state = AppState::for_tests();
    state.app_rtt = std::sync::Arc::new(crate::ws_rtt::AppRttStore::with_lag_max(lag_max));
    let server = serve_loopback(&state).await;
    let peer = SocketAddr::from(([127, 0, 0, 1], 50_094));
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    let st = &state;
    let syn = |ms: u64| move |client| replay_handshake(st, client, WINDOWS_CLASSIC, ms * 1000);
    let token = visit.token.as_str();
    let session = |i: usize| ws_session(server, token, clients[i], syn(handshakes_ms[i]));
    let (a, b, c) = if first_alone {
        let a = session(0).await;
        // The late tick a stall leaves is noted before the next one opens.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (b, c) = tokio::join!(session(1), session(2));
        (a, b, c)
    } else {
        tokio::join!(session(0), session(1), session(2))
    };
    let pings = [a, b, c].map(|s| s.expect("session completes").1);
    (visit, pings)
}

/// A browser `path_ms` away whose network stack answers pings after
/// `pong_ms` (`None`: never).
fn pinged(path_ms: u64, pong_ms: Option<u64>) -> WsClient {
    WsClient {
        pong_delay: pong_ms.map(std::time::Duration::from_millis),
        ..WsClient::browser(std::time::Duration::from_millis(path_ms))
    }
}

/// `/me` and the observation over `version`: (verdict, v21 risk).
async fn verdicts(visit: &Visit, version: Version) -> (Value, Value) {
    let me = visit.me(version, &probe_client(visit)).await;
    assert_documented(&me["signals"]);
    let risk = visit.observation(version, &probe_observation(visit)).await;
    assert_documented(&risk["signals"]);
    (me, risk)
}

fn ms(v: &Value) -> f64 {
    v.as_f64().unwrap_or_else(|| panic!("not a number: {v}"))
}

const SECOND: std::time::Duration = std::time::Duration::from_secs(1);

#[tokio::test]
async fn the_ping_caps_a_slow_renderer_s_app_rtt() {
    // A phone 10 ms away whose renderer takes 150 ms to answer: its pings,
    // answered in the network code, say the rest is time in the browser.
    let (visit, pings) = pinged_page(SECOND, [10; 3], [pinged(150, Some(10)); 3]).await;
    assert_eq!(pings, [6; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert!((150.0..175.0).contains(&ms(&s["ws_rtt_ms"])), "{s}");
        assert!((10.0..25.0).contains(&ms(&s["ws_stack_rtt_ms"])), "{s}");
        let cap = ms(&s["ws_stack_rtt_ms"]) + 10.0;
        assert!((ms(&s["ws_net_rtt_ms"]) - cap).abs() < 1e-6, "{s}");
        assert_eq!(s["ws_ping"], "near", "{s}");
        assert_eq!(s["ws_pong_late"], 0, "{s}");
        assert_eq!(s["relay_leg"], Value::Null, "{s}");
        for code in ["network.app_rtt", "network.relay_leg"] {
            assert!(!codes(&me["signals"]).contains(&code.to_owned()));
            assert!(!codes(&risk["signals"]).contains(&code.to_owned()));
        }
    }

    // The same renderer with no pongs: the JS RTT stands, and after one
    // unanswered ping no more are sent.
    let (visit, pings) = pinged_page(SECOND, [10; 3], [pinged(150, None); 3]).await;
    assert_eq!(pings, [1; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(
            (&s["ws_ping"], &s["ws_stack_rtt_ms"], &s["ws_net_rtt_ms"]),
            (&json!("nopong"), &Value::Null, &s["ws_rtt_ms"]),
            "{s}"
        );
        let leg = signal(&me, "network.relay_leg");
        assert!(
            leg["message"]
                .as_str()
                .unwrap()
                .ends_with("(TCP-terminating proxy)"),
            "{leg}"
        );
        assert_eq!(
            s["relay_leg"],
            json!({"leg": "120-250", "ping": false}),
            "{s}"
        );
        assert!(codes(&risk["signals"]).contains(&"network.relay_leg".to_owned()));
    }
}

#[tokio::test]
async fn a_queue_built_during_the_websocket_phase_is_not_a_relay() {
    // Uplink bloat after the first two handshakes: the third connection's
    // handshake and every later round trip queue behind it. The medians
    // say 362 − 51 ms; each connection against its own handshake 1 ms.
    let clients = [52, 362, 432].map(|ms| pinged(ms, Some(ms)));
    let (visit, _) = pinged_page(SECOND, [51, 50, 241], clients).await;
    let (me, risk) = verdicts(&visit, Version::HTTP_2).await;
    let s = &me["server"];
    assert_eq!(ms(&s["ws_tcp_rtt_ms"]), 51.0, "{s}");
    assert!(ms(&s["ws_rtt_ms"]) >= 362.0, "{s}");
    assert!((1.0..10.0).contains(&ms(&s["ws_pair_gap_ms"])), "{s}");
    // Two handshakes agree and the third does not: no excess to class.
    assert_eq!(s["ws_ping"], "nobase", "{s}");
    assert_eq!(s["relay_leg"], Value::Null, "{s}");
    for code in ["network.app_rtt", "network.relay_leg"] {
        assert!(!codes(&me["signals"]).contains(&code.to_owned()));
        assert!(!codes(&risk["signals"]).contains(&code.to_owned()));
    }
}

#[tokio::test]
async fn one_inflated_handshake_does_not_hide_a_relay() {
    // A relay near the server, one handshake inflated: the agreeing two
    // still pair 10 ms with 180 ms.
    let (visit, _) = pinged_page(SECOND, [10, 10, 200], [pinged(180, Some(180)); 3]).await;
    let (me, _) = verdicts(&visit, Version::HTTP_2).await;
    let s = &me["server"];
    assert!((170.0..190.0).contains(&ms(&s["ws_pair_gap_ms"])), "{s}");
    let leg = signal(&me, "network.relay_leg");
    assert!(
        leg["message"]
            .as_str()
            .unwrap()
            .ends_with("(TCP-terminating proxy)"),
        "{leg}"
    );
    // The handshakes disagree, so the pings have no class.
    assert_eq!(s["ws_ping"], "nobase", "{s}");
    assert_eq!(
        s["relay_leg"],
        json!({"leg": "120-250", "ping": false}),
        "{s}"
    );
}

#[tokio::test]
async fn a_relay_is_logged_by_its_ping_class_and_scores_nothing_new() {
    // A relay 10 ms from the server that relays pings too: 40 ms beyond every
    // handshake, below every scored tier.
    let (relay, _) = pinged_page(SECOND, [10; 3], [pinged(50, Some(50)); 3]).await;
    let (quiet, _) = pinged_page(SECOND, [10; 3], [pinged(50, None); 3]).await;
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&relay, version).await;
        let s = &me["server"];
        assert_eq!(s["ws_ping"], "relay", "{s}");
        assert!((40.0..55.0).contains(&ms(&s["ws_stack_excess_ms"])), "{s}");
        assert_eq!(s["relay_leg"], Value::Null, "{s}");
        for code in ["network.app_rtt", "network.relay_leg"] {
            assert!(!codes(&me["signals"]).contains(&code.to_owned()));
            assert!(!codes(&risk["signals"]).contains(&code.to_owned()));
        }
        let (without, _) = verdicts(&quiet, version).await;
        assert_eq!(without["server"]["ws_ping"], "nopong");
        assert_eq!(
            (&me["anonymity"], codes(&me["signals"])),
            (&without["anonymity"], codes(&without["signals"]))
        );
    }
}

#[tokio::test]
async fn no_pings_for_other_clients() {
    // Clients that may keep Nagle on get the rounds without pings.
    for ua in [CURL, SAFARI] {
        let client = WsClient {
            ua,
            nodelay: false,
            ..pinged(20, Some(20))
        };
        let (visit, pings) = pinged_page(SECOND, [10; 3], [client; 3]).await;
        assert_eq!(pings, [0; 3], "{ua}");
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        let s = &me["server"];
        assert_eq!(s["ws_ping"], "-", "{s}");
        assert_eq!(s["ws_pong_late"], Value::Null, "{s}");
        assert_eq!(s["ws_rtt_lagged"], false, "{s}");
        assert_eq!(s["ws_stack_rtt_ms"], Value::Null, "{s}");
        assert_eq!(s["ws_net_rtt_ms"], s["ws_rtt_ms"], "{s}");
        assert!((20.0..30.0).contains(&ms(&s["ws_rtt_ms"])), "{s}");
    }
}

#[tokio::test]
async fn a_lagging_server_counts_no_pong_but_still_caps_the_app_rtt() {
    // Every reply and pong read after a late tick (`lag_max` 0 makes every tick
    // late): the pongs are no ping RTT, but still cap the JS RTT (lag only
    // delays them), so no tier reads it as too high. The clock saw no stall
    // past its own ticks: the JS RTT without pongs keeps its leg
    // (`a_server_stall_alone_makes_no_leg` is the server's lag making none).
    let zero = std::time::Duration::ZERO;
    let (visit, _) = pinged_page(zero, [10; 3], [pinged(150, Some(10)); 3]).await;
    let (quiet, pings) = pinged_page(zero, [10; 3], [pinged(400, None); 3]).await;
    assert_eq!(pings, [1; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(
            (&s["ws_ping"], &s["ws_rtt_lagged"]),
            (&json!("lag"), &json!(true)),
            "{s}"
        );
        assert_eq!(s["ws_stack_rtt_ms"], Value::Null, "{s}");
        assert!((150.0..175.0).contains(&ms(&s["ws_rtt_ms"])), "{s}");
        assert!((20.0..35.0).contains(&ms(&s["ws_net_rtt_ms"])), "{s}");
        assert_eq!(s["relay_leg"], Value::Null, "{s}");
        for signals in [&me["signals"], &risk["signals"]] {
            for code in ["network.app_rtt", "network.relay_leg"] {
                assert!(!codes(signals).contains(&code.to_owned()), "{signals}");
            }
        }
        // Without pongs the JS RTT stands as it is, less a few ticks.
        let (bare, bare_risk) = verdicts(&quiet, version).await;
        let b = &bare["server"];
        assert_eq!(
            (&b["ws_ping"], &b["ws_rtt_lagged"]),
            (&json!("nopong"), &json!(true)),
            "{b}"
        );
        assert_eq!(b["ws_net_rtt_ms"], b["ws_rtt_ms"], "{b}");
        assert!(b["relay_leg"].is_object(), "{b}");
        for signals in [&bare["signals"], &bare_risk["signals"]] {
            assert!(
                codes(signals).contains(&"network.relay_leg".to_owned()),
                "{signals}"
            );
        }
    }
    // Pongs slower than their rounds' replies are samples, counted late:
    // the fastest is still above the JS round trip.
    let (visit, pings) = pinged_page(SECOND, [10; 3], [pinged(150, Some(200)); 3]).await;
    assert_eq!(pings, [6; 3]);
    let (me, _) = verdicts(&visit, Version::HTTP_2).await;
    let s = &me["server"];
    assert_eq!(s["ws_ping"], "late", "{s}");
    assert_eq!(s["ws_pong_late"], 6, "{s}");
    assert_eq!(
        s["relay_leg"],
        json!({"leg": "120-250", "ping": false}),
        "{s}"
    );
    assert!(codes(&me["signals"]).contains(&"network.relay_leg".to_owned()));
    // Lagged late pongs are not counted: their time may be the server's.
    let (visit, _) = pinged_page(zero, [10; 3], [pinged(150, Some(200)); 3]).await;
    let (me, _) = verdicts(&visit, Version::HTTP_2).await;
    let s = &me["server"];
    assert_eq!(
        (&s["ws_ping"], &s["ws_pong_late"]),
        (&json!("lag"), &json!(0)),
        "{s}"
    );
}

#[tokio::test]
async fn the_lag_clock_times_connections_without_pings_too() {
    // The lag gate on every `/ws` connection, not only pinged ones: Safari
    // gets no pings, so nothing caps its JS RTT (400 ms over 10 ms
    // handshakes). Timed while every tick was late it is lagged, timed
    // while the server kept up not; either way 35, as the clock saw no
    // stall past its ticks. Its rounds outlast the 1 s tolerance: a lag
    // clock left to pinged connections would read them late.
    let client = WsClient {
        ua: SAFARI,
        ..WsClient::browser(std::time::Duration::from_millis(400))
    };
    for lag_max in [std::time::Duration::ZERO, SECOND] {
        let (visit, pings) = pinged_page(lag_max, [10; 3], [client; 3]).await;
        assert_eq!(pings, [0; 3]);
        let lagged = lag_max.is_zero();
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let (me, risk) = verdicts(&visit, version).await;
            let s = &me["server"];
            assert_eq!(
                (&s["ws_ping"], &s["ws_rtt_lagged"]),
                (&json!("-"), &json!(lagged)),
                "{s}"
            );
            for signals in [&me["signals"], &risk["signals"]] {
                assert!(
                    codes(signals).contains(&"network.relay_leg".to_owned()),
                    "{lag_max:?} {signals}"
                );
            }
        }
    }
}

#[tokio::test]
async fn two_replies_read_late_make_the_batch_lagged() {
    // A stall that starts after the ready frame was read on time (cgroup
    // throttling, VM steal) delays the replies in flight. One late reply of
    // six leaves five prompt ones to bound the app RTT; two do not. Safari
    // 150 ms away over 10 ms handshakes (no pongs cap it), its first
    // connection's client blocking the runtime 1.5 s before one reply, or
    // two: each is read less its own stall, so the 140 ms leg the prompt
    // ones measured stands either way.
    // After a stall the server may read the late reply and send the next
    // challenge before the ticker runs: that challenge's reply is prompt.
    let client = WsClient {
        ua: SAFARI,
        ..WsClient::browser(std::time::Duration::from_millis(150))
    };
    let one = [0b1, 0b10, 0b100, 0b1000, 0b1_0000, 0b10_0000].map(|stalls| (stalls, false));
    for (stalls, lagged) in one.into_iter().chain([(0b11_0000, true), (0b101, true)]) {
        let first = WsClient { stalls, ..client };
        let (visit, pings) = ws_page(SECOND, [10; 3], [first, client, client], true).await;
        assert_eq!(pings, [0; 3]);
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let (me, risk) = verdicts(&visit, version).await;
            let s = &me["server"];
            assert_eq!(s["ws_rtt_lagged"], lagged, "{stalls:#b} {s}");
            for signals in [&me["signals"], &risk["signals"]] {
                assert!(
                    codes(signals).contains(&"network.relay_leg".to_owned()),
                    "{stalls:#b} {signals}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_ready_frame_read_late_makes_the_batch_lagged() {
    // Nothing caps the setup RTT: a stall before the ready frame makes the
    // batch late with all six replies prompt. Safari 150 ms away over 10 ms
    // handshakes, its first connection's client blocking the runtime 1.5 s
    // before its ready frame: lagged, and the setup is read less the stall,
    // but the app RTT its prompt replies measured holds none of it, so the
    // 140 ms leg stands.
    let client = WsClient {
        ua: SAFARI,
        ..WsClient::browser(std::time::Duration::from_millis(150))
    };
    let first = WsClient {
        stall_ready: true,
        ..client
    };
    let (visit, pings) = ws_page(SECOND, [10; 3], [first, client, client], true).await;
    assert_eq!(pings, [0; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(s["ws_rtt_lagged"], true, "{s}");
        assert!(s["relay_leg"].is_object(), "{s}");
        for signals in [&me["signals"], &risk["signals"]] {
            assert!(
                codes(signals).contains(&"network.relay_leg".to_owned()),
                "{signals}"
            );
        }
    }
}

#[tokio::test]
async fn a_server_stall_shorter_than_the_leg_leaves_its_tier() {
    // A late batch's times are read less the stalls the lag clock saw, not
    // dropped: 100 ms stalls beside a 390 ms leg leave it, where the 1.5 s ones
    // above leave none. Safari 400 ms away over 10 ms handshakes (no pongs),
    // its first connection's client blocking the runtime before replies 0 and
    // 2; and Chrome through a relay that relays pings, its first ready frame
    // held up. The store tolerates 50 ms.
    let ms = std::time::Duration::from_millis;
    let safari = WsClient {
        ua: SAFARI,
        ..WsClient::browser(ms(400))
    };
    let replies = WsClient {
        stalls: 0b101,
        stall: ms(100),
        ..safari
    };
    let chrome = pinged(400, Some(400));
    let ready = WsClient {
        stall_ready: true,
        stall: ms(100),
        ..chrome
    };
    for (clients, ping) in [
        ([replies, safari, safari], "-"),
        ([ready, chrome, chrome], "relay_far"),
    ] {
        let (visit, _) = ws_page(ms(50), [10; 3], clients, false).await;
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let (me, risk) = verdicts(&visit, version).await;
            let s = &me["server"];
            assert_eq!(
                (&s["ws_ping"], &s["ws_rtt_lagged"]),
                (&json!(ping), &json!(true)),
                "{s}"
            );
            assert!(s["relay_leg"].is_object(), "{s}");
            for signals in [&me["signals"], &risk["signals"]] {
                assert!(
                    codes(signals).contains(&"network.relay_leg".to_owned()),
                    "{signals}"
                );
            }
        }
    }
}

/// Blocks the test's runtime, the server's with it, `block` at a time,
/// `every` apart (zero: back to back), until dropped: a busy server.
fn busy_server(block: std::time::Duration, every: std::time::Duration) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        loop {
            if every.is_zero() {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(every).await;
            }
            std::thread::sleep(block);
        }
    }))
}

#[tokio::test]
async fn a_server_stall_alone_makes_no_leg() {
    // The server's lag alone makes no gap: Safari 10 ms away over 10 ms
    // handshakes, the server's runtime blocked 150 ms before five of each
    // connection's six replies, so each connection's app RTT holds that lag.
    // Timed with `LAG_MAX`, each reply read less its own stalls: no tier. The
    // same batches with the gate blind (1 s) read a leg: the protection is the
    // lag clock's, through `drive_ws_rtt`, `aggregate`, the pairing and the
    // scorers.
    let ms = std::time::Duration::from_millis;
    for stalls in [0b1_1111, 0b11_1110] {
        let client = WsClient {
            ua: SAFARI,
            stalls,
            stall: ms(150),
            ..WsClient::browser(ms(10))
        };
        for lag_max in [ms(10), SECOND] {
            let (visit, _) = ws_page(lag_max, [10; 3], [client; 3], false).await;
            let blind = lag_max == SECOND;
            for version in [Version::HTTP_2, Version::HTTP_3] {
                let (me, risk) = verdicts(&visit, version).await;
                let s = &me["server"];
                assert_eq!(s["ws_rtt_lagged"], !blind, "{stalls:#b} {s}");
                assert_eq!(s["relay_leg"].is_object(), blind, "{stalls:#b} {s}");
                for signals in [&me["signals"], &risk["signals"]] {
                    let codes = codes(signals);
                    assert_eq!(
                        codes.contains(&"network.relay_leg".to_owned()),
                        blind,
                        "{stalls:#b} {lag_max:?} {s} {signals}"
                    );
                    assert!(!codes.contains(&"network.app_rtt".to_owned()), "{signals}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_busy_server_leaves_a_long_leg_its_tier() {
    // A server busy enough that every lag tick runs more than `LAG_MAX` late,
    // blocked 16 ms at a time: a reply waits out a few of those stalls, not the
    // whole wait, so Safari 300 ms away over 10 ms handshakes keeps its 290 ms
    // leg (the lag summed over each wait would read as all of it).
    let ms = std::time::Duration::from_millis;
    let safari = WsClient {
        ua: SAFARI,
        ..WsClient::browser(ms(300))
    };
    let busy = busy_server(ms(16), std::time::Duration::ZERO);
    let (visit, _) = ws_page(ms(10), [10; 3], [safari; 3], false).await;
    drop(busy);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(s["ws_rtt_lagged"], true, "{s}");
        assert!(s["relay_leg"].is_object(), "{s}");
        for signals in [&me["signals"], &risk["signals"]] {
            assert!(
                codes(signals).contains(&"network.relay_leg".to_owned()),
                "{s} {signals}"
            );
        }
    }
}

#[tokio::test]
async fn a_ready_frame_held_long_discounts_only_the_setup() {
    // The server stalls 25 ms every 200 ms, timed with `LAG_MAX`; Safari 400 ms
    // away over 10 ms handshakes. A page that sends its ready frame 2.5 s late
    // (a script patching WebSocket.send, or a slow phone) lengthens only the
    // setup's wait, which is read less its own stalls; the prompt replies' app
    // RTT less theirs keeps the leg it has without the hold.
    let ms = std::time::Duration::from_millis;
    for hold in [0, 2500] {
        let client = WsClient {
            ua: SAFARI,
            ready_delay: ms(hold),
            ..WsClient::browser(ms(400))
        };
        let busy = busy_server(ms(25), ms(200));
        let (visit, _) = ws_page(ms(10), [10; 3], [client; 3], false).await;
        drop(busy);
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let (me, risk) = verdicts(&visit, version).await;
            let s = &me["server"];
            if hold > 0 {
                assert_eq!(s["ws_rtt_lagged"], true, "{s}");
            }
            assert!(s["relay_leg"].is_object(), "{hold} {s}");
            for signals in [&me["signals"], &risk["signals"]] {
                assert!(
                    codes(signals).contains(&"network.relay_leg".to_owned()),
                    "{hold} {s} {signals}"
                );
            }
        }
    }
}

#[tokio::test]
async fn late_replies_leave_a_relay_with_a_ping_rtt_its_tier() {
    // A relay that relays pings, its browser 135 ms beyond 10 ms handshakes:
    // its prompt pongs cap the net app RTT, so two replies read late cannot
    // raise it and the batch is not lagged. The pongs to the pings sent
    // right after those replies are prompt too. The renderer's 15 ms keeps
    // the suite's jitter from taking a pong past its reply + 10 ms.
    let client = pinged(150, Some(135));
    let first = WsClient {
        stalls: 0b101,
        ..client
    };
    let (visit, pings) = ws_page(SECOND, [10; 3], [first, client, client], true).await;
    assert_eq!(pings, [6; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(
            (&s["ws_ping"], &s["ws_rtt_lagged"]),
            (&json!("relay_far"), &json!(false)),
            "{s}"
        );
        assert_eq!(
            s["relay_leg"],
            json!({"leg": "120-250", "ping": true}),
            "{s}"
        );
        let leg = signal(&me, "network.relay_leg");
        assert!(
            leg["message"]
                .as_str()
                .unwrap()
                .contains("(TCP-terminating proxy;"),
            "{leg}"
        );
        assert!(codes(&risk["signals"]).contains(&"network.relay_leg".to_owned()));
    }
}

/// Late pongs are samples, so only an unanswered ping ends a connection's
/// pings, wherever two late pongs fall. Each ping costs a slow path a round
/// trip, but stopping after two late pongs would read the jittery relays
/// `network.relay_leg` reports as `nopong` again.
#[tokio::test]
async fn late_pongs_do_not_stop_the_pings() {
    let late = |pong_extra| WsClient {
        pong_extra,
        ..pinged(40, Some(10))
    };
    let (first, pings) = pinged_page(SECOND, [10; 3], [late([100, 100, 0, 0, 0, 0]); 3]).await;
    assert_eq!(pings, [6; 3]);
    let (last, pings) = pinged_page(SECOND, [10; 3], [late([0, 0, 0, 0, 100, 100]); 3]).await;
    assert_eq!(pings, [6; 3]);
    let outcome = |(me, risk): &(Value, Value)| {
        let s = &me["server"];
        assert_eq!(
            (&s["ws_ping"], &s["ws_pong_late"]),
            (&json!("near"), &json!(2)),
            "{s}"
        );
        assert!((10.0..25.0).contains(&ms(&s["ws_stack_rtt_ms"])), "{s}");
        (
            me["anonymity"].clone(),
            codes(&me["signals"]),
            codes(&risk["signals"]),
        )
    };
    for version in [Version::HTTP_2, Version::HTTP_3] {
        assert_eq!(
            outcome(&verdicts(&first, version).await),
            outcome(&verdicts(&last, version).await)
        );
    }
}

/// A residential or mobile proxy exit 230 ms behind 100 ms handshakes, whose
/// path jitters by 20 ms between a reply and its ping: every other pong comes
/// after its round's reply + 10 ms. They are samples, not dropped (`nopong`).
#[tokio::test]
async fn a_jittery_relay_keeps_its_pongs() {
    let client = WsClient {
        pong_extra: [0, 20, 0, 20, 0, 20],
        ..pinged(330, Some(330))
    };
    let (visit, pings) = pinged_page(SECOND, [100; 3], [client; 3]).await;
    assert_eq!(pings, [6; 3]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, risk) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(s["ws_ping"], "relay_far", "{s}");
        assert_eq!(s["ws_pong_late"], 3, "{s}");
        assert!((330.0..345.0).contains(&ms(&s["ws_stack_rtt_ms"])), "{s}");
        assert_eq!(
            s["relay_leg"],
            json!({"leg": "120-250", "ping": true}),
            "{s}"
        );
        let leg = signal(&me, "network.relay_leg");
        assert!(
            leg["message"]
                .as_str()
                .unwrap()
                .ends_with("pings show it too)"),
            "{leg}"
        );
        assert_eq!(leg["axis"], "anonymity");
        assert!(codes(&risk["signals"]).contains(&"network.relay_leg".to_owned()));
    }
}

/// The same relay leg with no pongs at all: the ping scores nothing.
#[tokio::test]
async fn a_relay_without_pongs_scores_the_same() {
    let jittery = WsClient {
        pong_extra: [0, 20, 0, 20, 0, 20],
        ..pinged(330, Some(330))
    };
    let (with, _) = pinged_page(SECOND, [100; 3], [jittery; 3]).await;
    let (without, _) = pinged_page(SECOND, [100; 3], [pinged(330, None); 3]).await;
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, _) = verdicts(&with, version).await;
        let (quiet, _) = verdicts(&without, version).await;
        let s = &quiet["server"];
        assert_eq!(s["ws_ping"], "nopong", "{s}");
        assert_eq!(s["ws_pong_late"], 0, "{s}");
        assert_eq!(s["relay_leg"]["ping"], false, "{s}");
        assert_eq!(
            (&quiet["anonymity"], codes(&quiet["signals"])),
            (&me["anonymity"], codes(&me["signals"]))
        );
    }
}

/// A queue that starts after all three handshakes (an upload, a call, a bloated
/// radio link) makes the shape a relay makes, pings included. It is reported as
/// a hidden leg, at the gap tier's anonymity.
#[tokio::test]
async fn a_queue_after_the_three_handshakes_ships_as_a_relay_leg() {
    let (visit, _) = pinged_page(SECOND, [50; 3], [pinged(350, Some(350)); 3]).await;
    let (direct, _) = pinged_page(SECOND, [50; 3], [pinged(50, Some(50)); 3]).await;
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let (me, _) = verdicts(&visit, version).await;
        let s = &me["server"];
        assert_eq!(
            s["relay_leg"],
            json!({"leg": "250-500", "ping": true}),
            "{s}"
        );
        assert!(codes(&me["signals"]).contains(&"network.relay_leg".to_owned()));
        // The 25 tier (gap 300 ms, ratio 7) on top of what the page load has
        // without the leg.
        let (base, _) = verdicts(&direct, version).await;
        assert_eq!(base["server"]["relay_leg"], Value::Null);
        assert_eq!(
            ms(&me["anonymity"]),
            ms(&base["anonymity"]) + 25.0,
            "{}",
            me["signals"]
        );
    }
}

/// WebKit gets no pings, so its round trip has no bound: the gap tier under the
/// hidden leg's code, never with `ping` (and never beside a geo-RTT finding,
/// which the flow tests cannot reach without GeoLite).
#[tokio::test]
async fn a_safari_relay_has_no_ping_bound() {
    let client = WsClient {
        ua: SAFARI,
        nodelay: false,
        ..pinged(180, Some(180))
    };
    let (visit, pings) = pinged_page(SECOND, [10; 3], [client; 3]).await;
    assert_eq!(pings, [0; 3]);
    let (me, risk) = verdicts(&visit, Version::HTTP_2).await;
    let s = &me["server"];
    assert_eq!(s["ws_ping"], "-", "{s}");
    assert_eq!(s["ws_pong_late"], Value::Null, "{s}");
    assert_eq!(
        s["relay_leg"],
        json!({"leg": "120-250", "ping": false}),
        "{s}"
    );
    assert!(codes(&risk["signals"]).contains(&"network.relay_leg".to_owned()));
}

#[tokio::test]
async fn a_nagle_on_hop_in_front_of_a_browser_times_the_reply_as_without_pings() {
    // A split-TCP proxy that keeps Nagle on, in front of Chrome. A pong still
    // unacknowledged when the reply follows would hold the reply until the
    // server's delayed ACK: ~45 ms more JS RTT, and a gap tier where a client
    // without pings scores nothing (path 95 with no ping RTT, path 123 capped
    // at ping + 10 ms, over 10 ms handshakes).
    let zero = std::time::Duration::ZERO;
    for (lag_max, path) in [(zero, 95), (SECOND, 95), (zero, 123), (SECOND, 123)] {
        for (ua, sent) in [(CHROME_WINDOWS, 6), (CURL, 0)] {
            let client = WsClient {
                ua,
                nodelay: false,
                ..pinged(path, Some(path))
            };
            let (visit, pings) = pinged_page(lag_max, [10; 3], [client; 3]).await;
            assert_eq!(pings, [sent; 3], "{ua}");
            let (me, risk) = verdicts(&visit, Version::HTTP_2).await;
            let s = &me["server"];
            assert!(
                ms(&s["ws_rtt_ms"]) < path as f64 + 20.0,
                "{ua} {lag_max:?} {s}"
            );
            if sent > 0 {
                // Lagged: the JS RTT as it is; otherwise capped at ping + 10.
                assert_eq!(s["ws_ping"] == "lag", lag_max.is_zero(), "{s}");
            }
            for code in ["network.app_rtt", "network.relay_leg"] {
                assert!(
                    !codes(&me["signals"]).contains(&code.to_owned()),
                    "{ua} {s}"
                );
                assert!(
                    !codes(&risk["signals"]).contains(&code.to_owned()),
                    "{ua} {s}"
                );
            }
        }
    }
}

/// One page load over loopback whose three `/ws` connections carry `stack`
/// in their (replayed) SYNs, then `POST /me` from a connection without a SYN
/// of its own, as an HTTP/3 `/me` has none. Returns the verdict.
async fn me_after_websockets(stack: Stack, extra: &[(&str, &str)]) -> Value {
    me_after_websockets_ip(stack, extra, [IpExtra::None; 3]).await
}

/// [`me_after_websockets`] with `ip[i]` on the `i`-th `/ws` SYN replayed.
async fn me_after_websockets_ip(stack: Stack, extra: &[(&str, &str)], ip: [IpExtra; 3]) -> Value {
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .user_agent(CHROME_WINDOWS)
        .build()
        .unwrap();
    let page = http
        .get(format!("http://{server}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let token = page.split("/h/").nth(1).unwrap().split('/').next().unwrap();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let syn = |client: SocketAddr| {
        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        replay_handshake_ip(&state, client, stack, 30_000, ip[i]);
    };
    let zero = std::time::Duration::ZERO;
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    let client =
        json!({"ua": CHROME_WINDOWS, "hp_token": token, "js": {"reported": true, "plugins": 5}});
    let mut post = http
        .post(format!("http://{server}/me"))
        .header("content-type", "application/json");
    for (name, value) in extra {
        post = post.header(*name, *value);
    }
    post.body(client.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_me_without_its_own_syn_is_judged_by_the_page_loads_websocket_syns() {
    // A Windows UA whose page-load TCP connections are a Linux stack.
    let me = me_after_websockets(LINUX_CLASSIC, &[]).await;
    assert_eq!(me["server"]["p0f_label"], "UNIX_OK", "{}", me["server"]);
    assert_eq!(me["server"]["fp_exact"], true);
    assert_eq!(me["server"]["syn_ip"]["df"], true, "{}", me["server"]);
    assert!(
        codes(&me["signals"]).contains(&"consistency.os_user_agent".to_owned()),
        "{}",
        me["signals"]
    );
    assert_ne!(me["action"], "clean");

    // A reduced MTU (1340) on a Windows stack: the VPN label rests on the
    // MSS alone, so it waits for independent tunnel evidence.
    let tunnel = Stack::Windows {
        window: 65535,
        mss: 1300,
    };
    let me = me_after_websockets(tunnel, &[]).await;
    assert_eq!(me["server"]["mtu"], 1340, "{}", me["server"]);
    assert_eq!(me["server"]["mtu_reduced"], true);
    let tunnel_codes = ["network.vpn_proxy", "network.mtu"];
    let found = codes(&me["signals"]);
    assert!(
        !found.iter().any(|c| tunnel_codes.contains(&c.as_str())),
        "{found:?}"
    );
    let me = me_after_websockets(tunnel, &[("via", "1.1 squid")]).await;
    let vpn = me["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["code"] == "network.vpn_proxy")
        .unwrap_or_else(|| panic!("{}", me["signals"]));
    assert_eq!(vpn["axis"], "anonymity");
}

#[tokio::test]
async fn ipv4_options_on_every_websocket_syn_reach_a_me_without_its_own() {
    const ROUTER_ALERT: IpExtra = IpExtra::V4Options(&[148, 4, 0, 0]);
    let me = me_after_websockets_ip(WINDOWS_CLASSIC, &[], [ROUTER_ALERT; 3]).await;
    assert_eq!(me["server"]["p0f_label"], "WINDOWS_OK", "{}", me["server"]);
    assert!(
        codes(&me["signals"]).contains(&"network.stack_anomaly".to_owned()),
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
    // On one of the three only: a path the page load did not keep.
    let none = IpExtra::None;
    let me = me_after_websockets_ip(WINDOWS_CLASSIC, &[], [ROUTER_ALERT, none, none]).await;
    assert_eq!(me["server"]["fp_exact"], true);
    assert!(
        !codes(&me["signals"]).contains(&"network.stack_anomaly".to_owned()),
        "{}",
        me["signals"]
    );
}

/// Over HTTP/3 `/me` has only a QUIC hello, which no TCP stack rule judges:
/// the page load's three `/ws` hellos stand in (full Chrome 155's, fresh and
/// resumed).
#[tokio::test]
async fn an_http3_me_is_judged_by_the_page_loads_websocket_hellos() {
    let [full, resumed] = crate::stack_fp::captured::CHROME155_WS.map(fixture);
    let me = |hellos: [Vec<u8>; 3], rendered: bool| async move {
        let mut visit =
            visit_with_websocket_hellos(CHROME_WINDOWS, WINDOWS_CLASSIC, hellos.map(Some)).await;
        visit.quic_hello = Some(tapped("chrome155_full"));
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = if rendered {
            rendered_client(&visit)
        } else {
            probe_client(&visit)
        };
        let me = visit.me(Version::HTTP_3, &client).await;
        assert_eq!(me["protocol"], "h3");
        assert!(me["server"]["ja4"].as_str().unwrap().starts_with("q13"));
        assert_documented(&me["signals"]);
        me
    };
    let real = [full.clone(), resumed.clone(), resumed.clone()];
    for rendered in [false, true] {
        let me = me(real.clone(), rendered).await;
        let ws = me["server"]["sibling_hello"]["ja4"].as_str().unwrap();
        assert!(ws.contains("_8daaf6152771_"), "{}", me["server"]);
        assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    }

    // The same Chrome with `--cipher-suite-blacklist`: fewer suites, all
    // Chromium's, are a setting, not another stack.
    let blacklist = fixture(crate::stack_fp::captured::CHROME155_WS_BLACKLIST);
    let fewer = me([blacklist.clone(), blacklist.clone(), blacklist], true).await;
    let ws = fewer["server"]["sibling_hello"]["ja4"].as_str().unwrap();
    assert!(ws.contains("_f91f431d341e_"), "{}", fewer["server"]);
    assert_eq!(findings(&fewer["signals"]), Vec::<String>::new());

    // The same hellos offering RC4 first: another TLS stack's cipher set.
    let rc4 = real.map(|h| crate::tls_fp::with_ciphers_prepended(&h, &[0x0005]));
    let me = me(rc4, false).await;
    assert_eq!(
        protocol_codes(&me["signals"]),
        ["protocol.tls_fingerprint"],
        "{}",
        me["signals"]
    );
    let tls = signal(&me, "protocol.tls_fingerprint");
    assert_eq!(tls["axis"], "automation");
    assert!(
        tls["message"]
            .as_str()
            .unwrap()
            .starts_with("TLS ClientHello on this page's WebSocket connections"),
        "{tls}"
    );
}

#[tokio::test]
async fn an_http3_observation_is_judged_by_the_page_loads_websocket_hellos_too() {
    // v21 takes the `/ws` hello as `/me` does: Chrome's own passes, an RC4
    // offer is the same stack finding, and behind a page that rendered both
    // read it as the path.
    let [full, resumed] = crate::stack_fp::captured::CHROME155_WS.map(fixture);
    let real = [full, resumed.clone(), resumed];
    let rc4 = real
        .clone()
        .map(|h| crate::tls_fp::with_ciphers_prepended(&h, &[0x0005]));
    for (hellos, foreign) in [(real, false), (rc4, true)] {
        let mut visit =
            visit_with_websocket_hellos(CHROME_WINDOWS, WINDOWS_CLASSIC, hellos.map(Some)).await;
        visit.quic_hello = Some(tapped("chrome155_full"));
        let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
        let risk = visit
            .observation(Version::HTTP_3, &probe_observation(&visit))
            .await;
        if !foreign {
            assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
            assert_eq!(protocol_codes(&risk["signals"]), Vec::<String>::new());
            continue;
        }
        let tls = signal(&me, "protocol.tls_fingerprint");
        assert_eq!(
            tls["message"],
            signal(&risk, "protocol.tls_fingerprint")["message"]
        );
        assert!(
            tls["message"]
                .as_str()
                .unwrap()
                .starts_with("TLS ClientHello on this page's WebSocket connections"),
            "{tls}"
        );
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
        assert_eq!(protocol_codes(&me["signals"]), ["network.interception"]);
        let risk = visit
            .observation(Version::HTTP_3, &probe_observation(&visit))
            .await;
        assert_eq!(
            protocol_codes(&risk["signals"]),
            ["network.interception"],
            "{}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn an_http3_ios_safari_observation_is_judged_by_its_websocket_hellos_too() {
    // v21 takes an iOS Safari 18+ page's `/ws` hellos as `/me` does; a macOS
    // Safari's stay unjudged in both.
    const MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15";
    for (ua, judged) in [
        (crate::stack_fp::captured::IPHONE_SAFARI_27, true),
        (MAC, false),
    ] {
        let [full, resumed] = crate::stack_fp::captured::CHROME155_WS.map(fixture);
        let chrome = [full, resumed.clone(), resumed];
        let mut visit = visit_with_websocket_hellos(ua, Stack::Darwin, chrome.map(Some)).await;
        visit.quic_hello = Some(tapped("safari270_ios"));
        let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
        let risk = visit
            .observation(Version::HTTP_3, &probe_observation(&visit))
            .await;
        let stack = |v: &Value| {
            v["signals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["code"] == "protocol.tls_fingerprint")
                .map(|s| s["message"].clone())
        };
        assert_eq!(stack(&me).is_some(), judged, "{ua}: {}", me["signals"]);
        assert_eq!(stack(&me), stack(&risk), "{ua}: {}", risk["signals"]);
        assert_documented(&risk["signals"]);
    }
}

/// An HTTP/3 `POST /me` with the quinn preface, from a page that rendered and
/// whose three `/ws` connections carried a carrier-clamped SYN (MSS 1380: an
/// MSS-only VPN label). `sni` is the name its QUIC connection asked for.
async fn rendered_h3_me_on_a_clamped_path(sni: &'static str) -> Value {
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let phone = SocketAddr::from(([127, 0, 0, 1], 50_090));
    let mut visit = Visit::start(&state, phone, CHROME_WINDOWS).await;
    visit.sni = Some(sni);
    visit.preface = Some(preface("quinn0.11"));
    let clamped = Stack::Windows {
        window: 65535,
        mss: 1380,
    };
    let syn = |client: SocketAddr| replay_handshake(&state, client, clamped, 30_000);
    let zero = std::time::Duration::ZERO;
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, &visit.token, zero, syn),
        ws_rtt_session_from(server, &visit.token, zero, syn),
        ws_rtt_session_from(server, &visit.token, zero, syn),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(me["server"]["p0f_label"], "WINDOWS_VPN", "{}", me["server"]);
    assert_documented(&me["signals"]);
    me
}

#[tokio::test]
async fn an_http3_me_whose_websocket_syns_came_in_fragments_shows_it() {
    // HTTP/3 has no SYN of its own: the page load's three `/ws` SYNs, all
    // fragmented, speak for it in both scorers.
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let peer = SocketAddr::from(([127, 0, 0, 1], 50_092));
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    let syn = |client: SocketAddr| {
        replay_handshake_ip(&state, client, WINDOWS_CLASSIC, 30_000, IpExtra::Fragmented)
    };
    let zero = std::time::Duration::ZERO;
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, &visit.token, zero, syn),
        ws_rtt_session_from(server, &visit.token, zero, syn),
        ws_rtt_session_from(server, &visit.token, zero, syn),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
    assert_eq!(me["server"]["p0f_label"], "WINDOWS_OK", "{}", me["server"]);
    assert_eq!(findings(&me["signals"]), ["network.stack_anomaly"]);
    assert_documented(&me["signals"]);
    let risk = visit
        .observation(Version::HTTP_3, &probe_observation(&visit))
        .await;
    assert!(
        codes(&risk["signals"]).contains(&"network.stack_anomaly".to_owned()),
        "{}",
        risk["signals"]
    );
    assert_documented(&risk["signals"]);
}

#[tokio::test]
async fn an_app_s_own_http3_stack_does_not_make_a_clamped_carrier_path_a_vpn() {
    // A phone app's HTTP/3 stack on a GTP-clamped mobile path: interception,
    // but no tunnel.
    let me = rendered_h3_me_on_a_clamped_path(HOST).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert!(
        me["anonymity_flags"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f != "VPN" && f != "reduced MTU")
    );

    // Interception that also shows outside QUIC (the TLS name apart from the
    // Host) but rides the phone's own SYN is on-device too: it does not
    // corroborate the clamped MSS either.
    let me = rendered_h3_me_on_a_clamped_path("cdn.example").await;
    let found = findings(&me["signals"]);
    assert!(
        found.contains(&"network.interception".to_owned()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"network.vpn_proxy".to_owned()),
        "{found:?}"
    );
}

#[tokio::test]
async fn websocket_probe_refuses_a_token_minted_for_another_client() {
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let foreign = state.honeypot.issue(peer(60, 0).ip());
    assert!(
        ws_rtt_session(server, &foreign, std::time::Duration::ZERO)
            .await
            .is_none()
    );
}

/// hyper's HTTP/1.1 writer drops a body of known length once its last byte
/// is written, without polling it to the end, so a tile counts on the frame
/// that ends it. Read over a real keep-alive socket, not `oneshot`.
#[tokio::test]
async fn decoy_tile_over_real_http1_counts_as_delivered() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = AppState::for_tests();
    let server = serve_loopback(&state).await;
    let ip: IpAddr = Ipv4Addr::LOCALHOST.into();
    let token = state.honeypot.issue(ip);
    let mut s = tokio::net::TcpStream::connect(server).await.unwrap();
    s.write_all(
        format!(
            "GET /h/{token}/1.bmp HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {CHROME_WINDOWS}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let body_len = loop {
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&chunk[..n]);
        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        let len: usize = head
            .split("content-length: ")
            .nth(1)
            .and_then(|v| v.split("\r\n").next())
            .and_then(|v| v.trim().parse().ok())
            .expect("a tile has a known length");
        if buf.len() >= end + 4 + len {
            break len;
        }
    };
    assert!(body_len >= 2048);
    // The socket is still open: nothing waited for the connection to end.
    assert_eq!(state.honeypot.fetched_for_token(&token, ip), 1);
    let series = state
        .behavior
        .assess_session(&token, crate::behavior::now_us());
    assert_eq!(series.samples, 1);
    drop(s);
}

// ---------------------------------------------------------------------------
// Contract with the homepage renderer
// ---------------------------------------------------------------------------

/// The `(warn_at, bad_at)` pair botguard-probe.js attaches to one scorer's
/// verdict, found by the scorer name in the comment that follows it.
fn ui_cutoffs(scorer: &str) -> (u32, u32) {
    let probe = include_str!("../static-web/products/botguard-probe.js");
    let line = probe
        .lines()
        .find(|l| l.contains("warn_at:") && l.contains(scorer))
        .unwrap_or_else(|| panic!("probe has no cut-offs for {scorer}"));
    let number = |key: &str| -> u32 {
        let rest = &line[line.find(key).unwrap() + key.len()..];
        rest.trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    (number("warn_at:"), number("bad_at:"))
}

/// The homepage summary segment a finding's code underlines, if any
/// (botguard-probe.js `SEGMENT_CODES`).
fn homepage_segment(code: &str) -> Option<&'static str> {
    let probe = include_str!("../static-web/products/botguard-probe.js");
    let start = probe.find("var SEGMENT_CODES = {").unwrap();
    let table = &probe[start..start + probe[start..].find("};").unwrap()];
    let mut segment = None;
    for line in table.lines().skip(1) {
        if let Some((name, _)) = line.trim().split_once(": [") {
            segment = Some(name);
        }
        if line.contains(&format!("\"{code}\"")) {
            return segment;
        }
    }
    None
}

#[test]
fn homepage_tier_cutoffs_are_the_scorers_own_action_bands() {
    for (scorer, action_for, ok, warn, bad) in [
        (
            "bot_score::action_for",
            bot_score::action_for as fn(u32) -> &'static str,
            "clean",
            "observe",
            "challenge",
        ),
        (
            "fp_v21",
            crate::fp_v21::action_for,
            "allow",
            "allow_log",
            "challenge",
        ),
    ] {
        let (warn_at, bad_at) = ui_cutoffs(scorer);
        assert_eq!(action_for(warn_at - 1), ok, "{scorer}");
        assert_eq!(action_for(warn_at), warn, "{scorer}");
        assert_eq!(action_for(bad_at - 1), warn, "{scorer}");
        assert_eq!(action_for(bad_at), bad, "{scorer}");
    }
}

#[test]
fn homepage_ranks_every_action_either_scorer_returns() {
    let probe = include_str!("../static-web/products/botguard-probe.js");
    let start = probe.find("var ACTION_RANK = {").unwrap();
    let ranks = &probe[start..start + probe[start..].find('}').unwrap()];
    let rank = |action: &str| -> u32 {
        let at = ranks
            .find(&format!(" {action}:"))
            .unwrap_or_else(|| panic!("ACTION_RANK lacks {action}"));
        ranks[at..]
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    // Same rank for the same severity band in both scorers' vocabularies.
    for score in 0..=100 {
        let me = rank(bot_score::action_for(score));
        let v21 = rank(crate::fp_v21::action_for(score));
        assert!(me <= 3 && v21 <= 3);
    }
    assert_eq!(rank("clean"), rank("allow"));
    assert_eq!(rank("observe"), rank("allow_log"));
    assert_eq!(rank("block"), rank("review_block"));
    // `verdict_pair` reconstructs the page's choice with the same ranks and
    // the same choice between the two scorers.
    for action in [
        "clean",
        "allow",
        "observe",
        "allow_log",
        "challenge",
        "block",
        "review_block",
    ] {
        assert_eq!(
            u32::from(bot_score::action_rank(action)),
            rank(action),
            "{action}"
        );
    }
    for source in [
        "ACTION_RANK.hasOwnProperty(a) ? ACTION_RANK[a] : 2",
        "(b.bot_score || 0) > (a.bot_score || 0) ? b : a",
        "actionRank(risk.final_action) < 3",
        "final_action: \"challenge\"",
    ] {
        assert!(probe.contains(source), "the probe changed: {source}");
    }
}

/// `/me`'s `untrusted` and `activation_no_input` are documented with every
/// case the probe leaves out, so a collector built from openapi.json counts
/// what the probe counts.
#[test]
fn openapi_describes_what_the_probe_leaves_out_of_its_interaction_counts() {
    let probe = include_str!("../static-web/products/botguard-probe.js");
    let openapi: Value = serde_json::from_str(include_str!("../static-web/openapi.json")).unwrap();
    let doc = |field: &str| {
        openapi["components"]["schemas"]["InteractionSignals"]["properties"][field]["description"]
            .as_str()
            .unwrap_or_else(|| panic!("openapi.json has no description for {field}"))
            .to_owned()
    };
    let ident = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    };

    // Every event field an excuse in synthetic() reads is named.
    let start = probe
        .find("function synthetic(e) {")
        .expect("probe has synthetic()");
    let excuses: String = probe[start..start + probe[start..].find("st.untrusted++;").unwrap()]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let mut fields: Vec<String> = excuses
        .match_indices("e.")
        .filter(|&(at, _)| {
            !excuses[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        })
        .map(|(at, _)| ident(&excuses[at + 2..]))
        .collect();
    fields.extend(excuses.match_indices("\" in e").map(|(at, _)| {
        let head = &excuses[..at];
        head[head.rfind('"').unwrap() + 1..].to_owned()
    }));
    let untrusted = doc("untrusted");
    for field in fields {
        if field != "isTrusted" && field != "type" {
            assert!(
                untrusted.contains(&field),
                "openapi.json's interaction.untrusted does not say how the probe uses {field}"
            );
        }
    }

    // Every reason the activation check abstains is listed.
    let abstain = probe
        .lines()
        .find(|l| l.contains("&& lastPress < flipAt) return;"))
        .expect("probe has the activation check's abstain line");
    let activation = doc("activation_no_input");
    for (at, _) in abstain.match_indices(" > inactiveAt") {
        let head = &abstain[..at];
        let name = ident(&head[head.rfind(|c: char| !c.is_ascii_alphanumeric()).unwrap() + 1..]);
        let phrase = match name.as_str() {
            "lastScroll" => "a scroll",
            "lastSynthetic" => "a script-dispatched input event",
            "lastUi" => "a <div> added directly under <html>",
            _ => panic!("describe {name} in activation_no_input and name its phrase here"),
        };
        assert!(
            activation.contains(phrase),
            "openapi.json's activation_no_input misses \"{phrase}\""
        );
    }
}

/// `value` holds every property `schema` requires, and none it does not list
/// where it forbids additional ones; follows `$ref`s and array items.
fn assert_fits_schema(openapi: &Value, schema: &Value, value: &Value, at: &str) {
    let schema = match schema["$ref"].as_str() {
        Some(r) => &openapi["components"]["schemas"][r.trim_start_matches("#/components/schemas/")],
        None => schema,
    };
    if let Some(items) = value.as_array() {
        for (i, item) in items.iter().enumerate() {
            assert_fits_schema(openapi, &schema["items"], item, &format!("{at}[{i}]"));
        }
        return;
    }
    let Some(object) = value.as_object() else {
        return;
    };
    for key in schema["required"].as_array().into_iter().flatten() {
        let key = key.as_str().unwrap();
        assert!(object.contains_key(key), "{at} misses required {key}");
    }
    for (key, v) in object {
        match schema["properties"].get(key) {
            Some(property) => assert_fits_schema(openapi, property, v, &format!("{at}.{key}")),
            None => assert_ne!(
                schema["additionalProperties"],
                json!(false),
                "openapi.json does not list {at}.{key}"
            ),
        }
    }
}

/// Both scorers' answers, through both listeners, fit openapi.json's
/// `MeVerdict` and `Observation` schemas, whose objects forbid properties
/// they do not list.
#[tokio::test]
async fn both_scorers_answers_fit_their_openapi_schemas() {
    let openapi: Value = serde_json::from_str(include_str!("../static-web/openapi.json")).unwrap();
    let state = AppState::for_tests();
    let peer = peer(10, 50_010);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_tcp(&visit.browser_tiles()).await;
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let me = visit.me(version, &probe_client(&visit)).await;
        let verdict = json!({"$ref": "#/components/schemas/MeVerdict"});
        assert_fits_schema(&openapi, &verdict, &me, "me");
        let body = probe_observation(&visit).to_string().into_bytes();
        let obs = visit.post(version, "/api/fp/observation", body).await;
        // Over h2 the missing QUIC is an anonymity flag.
        if version == Version::HTTP_2 {
            assert_eq!(obs["risk"]["anonymity_flags"], json!(["no QUIC"]));
        }
        let observation = json!({"$ref": "#/components/schemas/Observation"});
        assert_fits_schema(&openapi, &observation, &obs, "observation");
    }
}

#[tokio::test]
async fn both_scorers_of_one_page_load_are_paired_once() {
    let state = AppState::for_tests();
    let slots = |visit: &Visit| state.honeypot.verdict_slots(&visit.token).unwrap();
    // Flat `key=value` tokens only: one `=` per token.
    let flat = |s: &str| s.split(' ').all(|kv| kv.matches('=').count() == 1);
    for (n, version) in [(0u8, Version::HTTP_2), (1, Version::HTTP_3)] {
        let proto = if version == Version::HTTP_3 {
            "h3"
        } else {
            "h2"
        };
        let start = |i: u8| Visit::start(&state, peer(90 + 10 * n + i, 50_090), CHROME_WINDOWS);

        // A homepage load: both verdicts are kept until the pair is logged.
        let visit = start(0).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        visit.me(version, &probe_client(&visit)).await;
        visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(slots(&visit), (None, None, true), "{proto}");
        // A later verdict on the same page is not logged again.
        visit.me(version, &probe_client(&visit)).await;
        assert_eq!(slots(&visit), (None, None, true), "{proto}");

        // Only /me: its slot is what the visitor was told.
        let visit = start(1).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(version, &probe_client(&visit)).await;
        let (me_slot, v21_slot, paired) = slots(&visit);
        let me_only = me_slot.expect("the /me verdict is kept");
        assert_eq!(
            (
                json!(me_only.score),
                json!(me_only.action),
                me_only.protocol,
                me_only.page_ip
            ),
            (me["score"].clone(), me["action"].clone(), proto, true)
        );
        assert!(me_only.detail.starts_with("me_mods="), "{}", me_only.detail);
        assert_eq!((v21_slot, paired), (None, false));

        // Only the observation: its slot is the action the page receives.
        let visit = start(2).await;
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        let (me_slot, v21_slot, paired) = slots(&visit);
        let v21_slot = v21_slot.expect("the v21 verdict is kept");
        assert_eq!(
            (
                json!(v21_slot.score),
                json!(v21_slot.action),
                v21_slot.protocol
            ),
            (
                risk["bot_score"].clone(),
                risk["final_action"].clone(),
                proto
            )
        );
        assert!(
            v21_slot.detail.starts_with("v21_parts=a"),
            "{}",
            v21_slot.detail
        );
        assert_eq!((me_slot, paired), (None, false));
        // The line those two would log.
        let line = crate::web_service::verdict_pair_line(visit.peer.ip(), &me_only, &v21_slot);
        assert!(flat(line.strip_prefix("verdict_pair ").unwrap()), "{line}");

        // A live re-scoring is not the page's first verdict.
        let visit = start(3).await;
        visit
            .me(version, &patch(probe_client(&visit), json!({"live": true})))
            .await;
        assert_eq!(slots(&visit), (None, None, false), "{proto}");

        // The visitor's address changed after the page loaded: paired by the
        // token, and marked.
        let mut visit = start(4).await;
        visit.peer = peer(99 - n, 50_099);
        visit.me(version, &probe_client(&visit)).await;
        let (me_slot, _, paired) = slots(&visit);
        let me_slot = me_slot.expect("the /me verdict is kept");
        assert_eq!((me_slot.page_ip, paired), (false, false));
        // An unseen-honeypot hit, so `me_mods=` is not `-` here.
        assert!(
            me_slot.detail.starts_with("me_mods=honeypot:") && flat(&me_slot.detail),
            "{}",
            me_slot.detail
        );
        visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(slots(&visit), (None, None, true), "{proto}");
    }
}

#[tokio::test]
async fn sni_apart_from_host_is_a_client_setting_them_apart() {
    let state = AppState::for_tests();
    // A script connected to the address and named the site only in HTTP.
    let mut by_address = Visit::start(&state, peer(30, 50_030), CHROME_WINDOWS).await;
    by_address.sni = None;
    by_address.tiles_over_h3(&by_address.browser_tiles()).await;
    let me = by_address
        .me(Version::HTTP_2, &probe_client(&by_address))
        .await;
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.sni_host"],
        "{}",
        me["signals"]
    );
    let finding = me["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["code"] == "protocol.sni_host")
        .unwrap();
    assert_eq!(finding["axis"], "automation");
    assert_eq!(me["score"], 15);
    // v21 reads the same connection's server name, over either listener; its
    // report, as `/me`'s above, has no worker.
    let silent = patch(
        probe_observation(&by_address),
        json!({"media_codecs_worker": ""}),
    );
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let risk = by_address.observation(version, &silent).await;
        assert_eq!(
            findings(&risk["signals"]),
            ["protocol.sni_host"],
            "{version:?}: {}",
            risk["signals"]
        );
        assert_eq!(
            signal(&risk, "protocol.sni_host")["message"],
            finding["message"]
        );
        assert_eq!(risk["protocol_mismatch_score"], 15);
        assert_documented(&risk["signals"]);
    }
    assert_documented(&me["signals"]);

    // Domain fronting: another name in TLS than in HTTP. Under a page that
    // rendered normally it is a fact about the path (a fronting proxy in
    // front of the browser), so it collapses into interception.
    let mut fronted = Visit::start(&state, peer(31, 50_031), CHROME_WINDOWS).await;
    fronted.sni = Some("cdn.example");
    fronted.tiles_over_h3(&fronted.browser_tiles()).await;
    let rendered = patch(
        probe_client(&fronted),
        json!({"contexts": {"reported": true,
            "main": {"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"], "hardware_concurrency": 8, "timezone": "Europe/Berlin"},
            "worker": {"ua": CHROME_WINDOWS, "platform": "Win32", "languages": ["en-US"], "hardware_concurrency": 8, "timezone": "Europe/Berlin"}}}),
    );
    let me = fronted.me(Version::HTTP_2, &rendered).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 1);
    // v21 reads the same path, through its own collapse.
    let risk = fronted
        .observation(Version::HTTP_2, &probe_observation(&fronted))
        .await;
    assert_eq!(
        findings(&risk["signals"]),
        ["network.interception"],
        "{}",
        risk["signals"]
    );
    assert_eq!(
        signal(&risk, "network.interception")["message"],
        signal(&me, "network.interception")["message"]
    );
    assert_eq!(risk["bot_score"], 0, "{risk}");
    assert_documented(&risk["signals"]);
    // Without its worker's answer it is the client's own doing in v21 too.
    let silent = patch(
        probe_observation(&fronted),
        json!({"media_codecs_worker": ""}),
    );
    let risk = fronted.observation(Version::HTTP_2, &silent).await;
    assert_eq!(findings(&risk["signals"]), ["protocol.sni_host"]);
    assert_eq!(risk["protocol_mismatch_score"], 20);

    // A second client sends the same agreeing payload but fetched only what
    // a reading of the HTML finds without layout: the eager images and the
    // pointer beacon. Saying the page was hidden excuses the missing lazy
    // images from the image count, not from the collapse.
    let mut scripted = Visit::start(&state, peer(33, 50_033), CHROME_WINDOWS).await;
    scripted.sni = Some("cdn.example");
    let mut fetched = scripted.tiles(|r| matches!(r, Role::Eager | Role::Css(Media::Fine)));
    scripted.tiles_over_h3(&fetched).await;
    let hidden = patch(
        rendered,
        json!({"hp_token": scripted.token, "assets": {"page_hidden": true}}),
    );
    let me = scripted.me(Version::HTTP_2, &hidden).await;
    assert_eq!(me["server"]["honeypot_in_view"], false);
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.sni_host"],
        "{}",
        me["signals"]
    );
    let risk = scripted
        .observation(Version::HTTP_2, &probe_observation(&scripted))
        .await;
    assert_eq!(
        findings(&risk["signals"]),
        ["protocol.sni_host"],
        "{}",
        risk["signals"]
    );
    // Asking for every image in the HTML, the trap included, does not stand
    // in for the layout either.
    fetched.extend(scripted.img_tiles_in_html());
    scripted.tiles_over_h3(&fetched).await;
    let me = scripted.me(Version::HTTP_2, &hidden).await;
    assert_eq!(
        (
            &me["server"]["honeypot_in_view"],
            &me["server"]["honeypot_trap"]
        ),
        (&json!(true), &json!(true))
    );
    assert_eq!(
        findings(&me["signals"]),
        ["protocol.sni_host"],
        "{}",
        me["signals"]
    );
}

#[tokio::test]
async fn a_vpn_reverse_name_is_anonymity_in_both_scorers() {
    let mut state = AppState::for_tests();
    // Lookups on, and this visitor's reverse name already answered.
    let cache = crate::rdns::RdnsCache::with_resolver("127.0.0.1:9".parse().unwrap());
    cache.insert(peer(32, 50_032).ip(), "vpn-exit-7.example.net");
    state.rdns = std::sync::Arc::new(cache);
    let visit = Visit::start(&state, peer(32, 50_032), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;

    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.rdns"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["score"], 1);
    assert_eq!(me["anonymity"], 30);
    assert_eq!(me["anonymity_flags"], json!(["reverse DNS"]));
    assert_eq!(me["server"]["rdns"]["class"], "vpn");

    let risk = visit
        .observation(Version::HTTP_3, &probe_observation(&visit))
        .await;
    assert_eq!(
        findings(&risk["signals"]),
        ["network.rdns"],
        "{}",
        risk["signals"]
    );
    assert_eq!(risk["anonymity"], 30);
    assert_documented(&me["signals"]);
    assert_documented(&risk["signals"]);
}

/// A state with reverse-name lookups on and `ip`'s already answered with a
/// VPN operator's name, or a plain one.
fn state_with_vpn_reverse_name(ip: Option<IpAddr>) -> AppState {
    let mut state = AppState::for_tests();
    if let Some(ip) = ip {
        let cache = crate::rdns::RdnsCache::with_resolver("127.0.0.1:9".parse().unwrap());
        cache.insert(ip, "vpn-exit-7.example.net");
        state.rdns = std::sync::Arc::new(cache);
    }
    state
}

/// What a verdict's anonymity axis says: the score, the flags, the codes.
fn anonymity_axis(verdict: &Value) -> (Value, Value, Vec<String>) {
    let codes = verdict["signals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["axis"] == "anonymity")
        .map(|s| s["code"].as_str().unwrap().to_owned())
        .collect();
    (
        verdict["anonymity"].clone(),
        verdict["anonymity_flags"].clone(),
        codes,
    )
}

#[tokio::test]
async fn an_mss_only_vpn_label_is_the_same_finding_in_both_scorers() {
    // A SYN whose VPN label rests on its MSS (1300, which carriers' clamps may
    // send too) under its own OS's UA: held by both scorers on its own, and
    // beside a VPN reverse name the label's own finding in both, read from the
    // connection's SYN over HTTP/2 and from the page load's `/ws` SYNs over
    // HTTP/3.
    let cases = [
        (
            CHROME_WINDOWS,
            Stack::Windows {
                window: 65535,
                mss: 1300,
            },
            "Using VPN/Proxy",
            45,
        ),
        (
            CHROME_LINUX,
            Stack::Linux {
                window: 65535,
                mss: 1300,
            },
            "VPN in connection",
            30,
        ),
    ];
    for (ua, stack, label_reason, points) in cases {
        for named in [false, true] {
            let peer = peer(61, 50_061);
            let state = state_with_vpn_reverse_name(named.then_some(peer.ip()));
            replay_handshake(&state, peer, stack, 30_000);
            let visit = Visit::start(&state, peer, ua).await;
            visit.tiles_over_h3(&visit.browser_tiles()).await;
            let h2 = (
                visit.me(Version::HTTP_2, &probe_client(&visit)).await,
                visit
                    .observation(Version::HTTP_2, &probe_observation(&visit))
                    .await,
            );
            let loopback = IpAddr::from([127, 0, 0, 1]);
            let state = state_with_vpn_reverse_name(named.then_some(loopback));
            let visit = visit_with_websocket_hellos_in(state, ua, stack, [None, None, None]).await;
            let h3 = (
                visit.me(Version::HTTP_3, &probe_client(&visit)).await,
                visit
                    .observation(Version::HTTP_3, &probe_observation(&visit))
                    .await,
            );
            for (proto, (me, risk)) in [("h2", h2), ("h3", h3)] {
                let case = format!("{ua} over {proto}, VPN name {named}");
                assert_eq!(me["server"]["mtu"], 1340, "{case}: {}", me["server"]);
                assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
                let vpn = |v: &Value| {
                    v["signals"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|s| s["code"] == "network.vpn_proxy")
                        .map(|s| s["message"].clone())
                };
                assert_eq!(vpn(&me), vpn(&risk), "{case}");
                if named {
                    assert_eq!(vpn(&risk), Some(json!(label_reason)), "{case}");
                    assert_eq!(risk["anonymity"], points, "{case}: {}", risk["reasons"]);
                } else {
                    let (_, _, codes) = anonymity_axis(&risk);
                    assert!(codes.is_empty(), "{case}: {codes:?}");
                }
                assert_documented(&risk["signals"]);
            }
        }
    }
}

#[tokio::test]
async fn a_vpn_apps_own_mss_is_the_label_in_both_scorers() {
    // An MSS no known carrier clamp sends (`bot_score::VPN_ONLY_MSS_V4`) on a
    // Linux stack: the WireGuard Android app's (1240), a multihop WireGuard
    // tunnel's (1265). The `UNIX_VPN` label is the finding beside nothing, from
    // the connection's SYN over HTTP/2 and the page load's `/ws` SYNs over
    // HTTP/3. On a Windows stack, where no VPN is known at these values, the
    // label waits. `capture_stats` counts each first `/me` under its value, SYN
    // family and network.
    let cases = [
        (
            CHROME_LINUX,
            Stack::Linux {
                window: 65535,
                mss: 1240,
            },
            Some(("VPN in connection", 30)),
            "4/1240/U:0:0:1",
        ),
        (
            CHROME_LINUX,
            Stack::Linux {
                window: 65535,
                mss: 1265,
            },
            Some(("VPN in connection", 30)),
            "4/1265/U:0:0:1",
        ),
        (
            CHROME_WINDOWS,
            Stack::Windows {
                window: 65535,
                mss: 1265,
            },
            None,
            "4/1265/W:0:0:1",
        ),
    ];
    for (ua, stack, label, counted) in cases {
        let peer = peer(62, 50_062);
        let state = AppState::for_tests();
        replay_handshake(&state, peer, stack, 30_000);
        let visit = Visit::start(&state, peer, ua).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let h2 = (
            visit.me(Version::HTTP_2, &probe_client(&visit)).await,
            visit
                .observation(Version::HTTP_2, &probe_observation(&visit))
                .await,
        );
        assert_eq!(state.fp.take_mss_me(), counted, "{ua} over h2");
        let state = AppState::for_tests();
        let visit =
            visit_with_websocket_hellos_in(state.clone(), ua, stack, [None, None, None]).await;
        let h3 = (
            visit.me(Version::HTTP_3, &probe_client(&visit)).await,
            visit
                .observation(Version::HTTP_3, &probe_observation(&visit))
                .await,
        );
        assert_eq!(state.fp.take_mss_me(), counted, "{ua} over h3");
        for (proto, (me, risk)) in [("h2", h2), ("h3", h3)] {
            let case = format!("{ua} at {counted} over {proto}");
            assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
            for verdict in [&me, &risk] {
                let Some((label_reason, points)) = label else {
                    let (_, _, codes) = anonymity_axis(verdict);
                    assert!(codes.is_empty(), "{case}: {codes:?}");
                    continue;
                };
                assert_eq!(
                    anonymity_axis(verdict),
                    (
                        json!(points),
                        json!(["VPN"]),
                        vec!["network.vpn_proxy".to_owned()]
                    ),
                    "{case}: {}",
                    verdict["reasons"]
                );
                let vpn = verdict["signals"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|s| s["code"] == "network.vpn_proxy")
                    .map(|s| s["message"].clone());
                assert_eq!(vpn, Some(json!(label_reason)), "{case}");
                assert_documented(&verdict["signals"]);
            }
        }
    }
}

#[tokio::test]
async fn an_exit_with_no_asn_record_confirms_a_clamped_mss_in_both_scorers() {
    // A Linux SYN at MSS 1300 (which carriers' clamps may send too) from an
    // address the ASN database has no record of, as a VPN's exit may have none:
    // a weak finding of its own that confirms the label in both scorers. From
    // an access network's listed address the label waits, and beside a
    // full-size MSS the missing record is no finding.
    let mut state = AppState::for_tests();
    state.asn = crate::asn::AsnDb::lower_half_listed();
    let clamped = Stack::Linux {
        window: 65535,
        mss: 1300,
    };
    let full = Stack::Linux {
        window: 65535,
        mss: 1460,
    };
    let unlisted: IpAddr = [198, 41, 0, 4].into();
    let listed: IpAddr = [8, 8, 8, 8].into();
    for (ip, port, stack, expected) in [
        (
            unlisted,
            50_063,
            clamped,
            vec!["network.no_asn".to_owned(), "network.vpn_proxy".to_owned()],
        ),
        (listed, 50_064, clamped, vec![]),
        (unlisted, 50_065, full, vec![]),
    ] {
        let peer = SocketAddr::new(ip, port);
        replay_handshake(&state, peer, stack, 30_000);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        let risk = visit
            .observation(Version::HTTP_2, &probe_observation(&visit))
            .await;
        let case = format!("{peer}, MSS {}", me["server"]["mss"]);
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
        let (anonymity, flags, codes) = anonymity_axis(&me);
        assert_eq!(codes, expected, "{case}: {}", me["reasons"]);
        if expected.is_empty() {
            assert_eq!(anonymity, 0, "{case}");
        } else {
            assert_eq!(anonymity, 30, "{case}");
            assert_eq!(flags, json!(["no ASN record", "VPN"]), "{case}");
        }
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);
    }
    // One clamped first `/me` from each network; the full-size MSS is none.
    assert_eq!(state.fp.take_mss_me(), "4/1300/U:0:1:1");
}

#[tokio::test]
async fn an_interceptors_own_syn_confirms_a_reduced_mtu_in_both_scorers() {
    // RC4-offering `/ws` hellos behind a page that rendered: TLS inspection in
    // both scorers. Under the UA's OS stack (a Windows VPN label under Windows
    // Chrome) the interceptor runs on the device and the clamp may be a
    // carrier's; a Linux stack is another machine's, so its reduced MTU counts
    // in both.
    let [full, resumed] = crate::stack_fp::captured::CHROME155_WS.map(fixture);
    let rc4 = [full, resumed.clone(), resumed]
        .map(|h| Some(crate::tls_fp::with_ciphers_prepended(&h, &[0x0005])));
    for (stack, mtu) in [
        (
            Stack::Windows {
                window: 65535,
                mss: 1380,
            },
            false,
        ),
        (
            Stack::Linux {
                window: 65535,
                mss: 1380,
            },
            true,
        ),
    ] {
        let mut visit = visit_with_websocket_hellos(CHROME_WINDOWS, stack, rc4.clone()).await;
        visit.quic_hello = Some(tapped("chrome155_full"));
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_3, &rendered_client(&visit)).await;
        let risk = visit
            .observation(Version::HTTP_3, &probe_observation(&visit))
            .await;
        let expected: &[&str] = if mtu {
            &["network.interception", "network.mtu"]
        } else {
            &["network.interception"]
        };
        for verdict in [&me, &risk] {
            let (_, _, codes) = anonymity_axis(verdict);
            assert_eq!(codes, expected, "{}", verdict["reasons"]);
        }
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk));
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn the_path_evidence_is_the_same_finding_in_both_scorers() {
    // What `/me` reads of the path besides the SYN's MSS, through both routers:
    // a forwarding header a proxy added (with a private client address), the
    // page's UDP leaving from another address (the TURN endpoint) or from
    // another of the connection's /24, the page's WebRTC addresses (a reflexive
    // one elsewhere, or one beside the page's own UDP), and a peer two hops
    // away (over HTTP/3 the page's `/ws` SYNs'). Each is the same finding with
    // the same points in both scorers.
    type Setup = fn(&mut Visit, &mut Value, &mut Value);
    // The page's WebRTC addresses, in both reports.
    fn webrtc(client: &mut Value, observation: &mut Value, ip: &str) {
        *client = patch(
            client.clone(),
            json!({"webrtc": {"public_ips": [ip], "srflx_candidates": [ip], "mdns_only": false}}),
        );
        *observation = patch(
            observation.clone(),
            json!({"webrtc_public_ips": [ip], "webrtc_srflx": [ip]}),
        );
    }
    let cases: [(&str, &[&str], u64, Setup); 5] = [
        (
            "forwarding headers",
            &["network.proxy_header", "network.proxy_header"],
            14,
            |visit, _, _| {
                visit.extra_headers = vec![("via", "1.1 squid"), ("x-forwarded-for", "10.0.0.7")];
            },
        ),
        (
            "UDP elsewhere",
            &["network.udp_egress"],
            25,
            |visit, _, _| {
                let udp = "81.2.69.160".parse().unwrap();
                visit.state.honeypot.record_udp_egress(&visit.token, udp);
            },
        ),
        (
            "a WebRTC split",
            &["network.webrtc_split"],
            25,
            |_, client, observation| {
                webrtc(client, observation, "81.2.69.160");
            },
        ),
        (
            "a WebRTC address beside our UDP",
            &["network.webrtc_split"],
            8,
            |visit, client, observation| {
                visit
                    .state
                    .honeypot
                    .record_udp_egress(&visit.token, visit.peer.ip());
                webrtc(client, observation, "81.2.69.160");
            },
        ),
        (
            // The connection's own network (a carrier's NAT pool): no split,
            // and the WebRTC address beside it the weak tier.
            "UDP from another address of the connection's /24",
            &["network.webrtc_split"],
            8,
            |visit, client, observation| {
                let udp = "185.199.108.99".parse().unwrap();
                visit.state.honeypot.record_udp_egress(&visit.token, udp);
                webrtc(client, observation, "81.2.69.160");
            },
        ),
    ];
    // A public connection with no country, and the UDP egress elsewhere in
    // one, so the endpoint's findings read their network and country.
    let conn = SocketAddr::from(([185, 199, 108, 64], 50_064));
    for (what, expected, anonymity, setup) in cases {
        for version in [Version::HTTP_2, Version::HTTP_3] {
            let mut state = AppState::for_tests();
            state.geo = crate::geo_rtt::GeoDb::lower_half_in("GB");
            let mut visit = Visit::start(&state, conn, CHROME_WINDOWS).await;
            visit.quic_hello = Some(tapped("chrome155_full"));
            visit.tiles_over_h3(&visit.browser_tiles()).await;
            let (mut client, mut observation) = (probe_client(&visit), probe_observation(&visit));
            setup(&mut visit, &mut client, &mut observation);
            let me = visit.me(version, &client).await;
            let risk = visit.observation(version, &observation).await;
            let case = format!("{what} over {version:?}");
            assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
            let (points, _, codes) = anonymity_axis(&risk);
            let expected: Vec<String> = expected.iter().map(|c| (*c).to_owned()).collect();
            assert_eq!(
                (points, codes),
                (json!(anonymity), expected),
                "{case}: {}",
                risk["reasons"]
            );
            let messages = |v: &Value| findings(&v["signals"]).len();
            assert_eq!(messages(&me), messages(&risk), "{case}");
            if what == "UDP elsewhere" {
                // The egress's country, from the GeoIP database, in both.
                for v in [&me, &risk] {
                    assert!(
                        v["reasons"].as_array().unwrap().iter().any(|r| r
                            .as_str()
                            .unwrap()
                            .starts_with("UDP egress 81.2.69.160, GB differs")),
                        "{case}: {}",
                        v["reasons"]
                    );
                }
            }
            assert_documented(&risk["signals"]);
        }
    }
    // A peer two hops away (its SYN's TTL 62 under Linux's 64), from a public
    // address: a proxy or VPN exit beside the server. Over HTTP/3 the hop
    // count is the page load's `/ws` SYNs'.
    let near = IpAddr::from([81, 2, 69, 170]);
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let visit = if version == Version::HTTP_2 {
            let state = AppState::for_tests();
            let near = SocketAddr::new(near, 50_065);
            replay_handshake_hops(&state, near, LINUX_CURRENT, 2_000, 2);
            Visit::start(&state, near, CHROME_LINUX).await
        } else {
            let near_syns = |state: &AppState, _: usize, client: SocketAddr| {
                replay_handshake_hops(state, client, LINUX_CURRENT, 2_000, 2);
            };
            let mut visit =
                visit_with_websockets_from(AppState::for_tests(), near, CHROME_LINUX, near_syns)
                    .await;
            visit.quic_hello = Some(tapped("chrome155_full"));
            visit
        };
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(version, &probe_client(&visit)).await;
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(me["server"]["hops"], 2, "{version:?}");
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{version:?}");
        assert_eq!(
            anonymity_axis(&risk),
            (
                json!(12),
                json!(["nearby exit"]),
                vec!["network.hop_count".to_owned()]
            ),
            "{version:?}: {}",
            risk["reasons"]
        );
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn a_syn_of_another_os_is_the_same_finding_in_both_scorers() {
    // A Windows Chrome page whose TCP connection a Linux machine opened, over
    // HTTP/2 (its own SYN) and HTTP/3 (the page load's `/ws` SYNs). With the
    // page laid out and its worker answering, both scorers name the relay
    // alike; a page whose report says Linux is the spoofed UA in both (the
    // SYN's 70, counted once with the platform's views), and with
    // navigator.webdriver it blocks in both; without the worker's answer it is
    // undecided in both. Decoys against a rendering browser (none of the
    // tracked images fetched, or both pointer beacons) keep it a block modality
    // in both, read from the page's decoys.
    async fn page(version: Version, last: u8) -> Visit {
        if version == Version::HTTP_2 {
            let state = AppState::for_tests();
            let p = peer(last, 50_000 + u16::from(last));
            replay_handshake(&state, p, LINUX_CURRENT, 23_000);
            Visit::start(&state, p, CHROME_WINDOWS).await
        } else {
            let mut visit = visit_with_websocket_syns(CHROME_WINDOWS, LINUX_CURRENT).await;
            visit.quic_hello = Some(tapped("chrome155_full"));
            visit
        }
    }
    let linux_platform = |client: Value, observation: Value| {
        (
            patch(
                client,
                json!({"js": {"platform": "Linux x86_64", "ua_data_platform": "Linux"}}),
            ),
            patch(
                observation,
                json!({"platform": "Linux x86_64", "uach_platform": "Linux"}),
            ),
        )
    };
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let visit = page(version, 66).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let relay = |v: &Value| {
            v["signals"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["code"] == "network.tcp_relay")
                .map(|s| s["message"].clone())
        };
        let case = format!("over {version:?}");

        let me = visit.me(version, &rendered_client(&visit)).await;
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
        assert_eq!(relay(&me), relay(&risk), "{case}");
        assert!(
            relay(&risk).is_some_and(|m| m
                .as_str()
                .unwrap()
                .ends_with("(SYN from a Linux stack, User-Agent says Windows)")),
            "{case}: {}",
            risk["reasons"]
        );
        assert_eq!(
            (risk["bot_score"].as_u64(), &risk["final_action"]),
            (Some(0), &json!("allow")),
            "{case}"
        );

        // The page says Linux: a UA switcher's lie, told once.
        let (client, observation) =
            linux_platform(rendered_client(&visit), probe_observation(&visit));
        let me = visit.me(version, &client).await;
        let risk = visit.observation(version, &observation).await;
        for v in [&me, &risk] {
            assert!(
                codes(&v["signals"]).contains(&"consistency.os_user_agent".to_owned()),
                "{case}: {}",
                v["signals"]
            );
            assert!(relay(v).is_none(), "{case}");
        }
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
        assert_eq!(
            (me["score"].as_u64(), risk["bot_score"].as_u64()),
            (Some(70), Some(70)),
            "{case}: {} / {}",
            me["reasons"],
            risk["reasons"]
        );
        assert_eq!(
            (&me["action"], &risk["final_action"]),
            (&json!("challenge"), &json!("challenge")),
            "{case}"
        );

        // With navigator.webdriver too: automation in both.
        let (client, observation) = (
            patch(client, json!({"js": {"webdriver": true}})),
            patch(observation, json!({"webdriver": true})),
        );
        let me = visit.me(version, &client).await;
        let risk = visit.observation(version, &observation).await;
        assert_eq!(
            (&me["action"], &risk["final_action"]),
            (&json!("block"), &json!("review_block")),
            "{case}"
        );

        // No worker answered: undecided, in neither scorer a block modality.
        let me = visit.me(version, &probe_client(&visit)).await;
        let observation = patch(
            probe_observation(&visit),
            json!({"media_codecs_worker": ""}),
        );
        let risk = visit.observation(version, &observation).await;
        for v in [&me, &risk] {
            assert!(
                codes(&v["signals"]).contains(&"consistency.os_user_agent".to_owned()),
                "{case}: {}",
                v["signals"]
            );
        }
        assert_eq!(anonymity_axis(&me), anonymity_axis(&risk), "{case}");
        assert_eq!(
            (me["score"].as_u64(), risk["bot_score"].as_u64()),
            (Some(70), Some(70)),
            "{case}"
        );
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);

        // Decoys against a rendering browser, with the worker answering and
        // a permission state no browser has (10, the client modality): the
        // SYN's 70 is the second modality, so both block. Undecided, v21
        // would challenge. The conflicting beacons score 20 of their own.
        for (what, last, beacons) in [("no image fetched", 67, false), ("both beacons", 68, true)] {
            let visit = page(version, last).await;
            if beacons {
                visit
                    .tiles_over_h3(&visit.tiles(|r| {
                        matches!(
                            r,
                            Role::Eager | Role::LazyInView | Role::Css(Media::Fine | Media::Coarse)
                        )
                    }))
                    .await;
            }
            let client = patch(
                rendered_client(&visit),
                json!({"js": {"permission_anomaly": true}}),
            );
            let observation = patch(
                probe_observation(&visit),
                json!({"permission_anomaly": true}),
            );
            let me = visit.me(version, &client).await;
            let risk = visit.observation(version, &observation).await;
            let case = format!("{what} over {version:?}");
            for v in [&me, &risk] {
                assert!(
                    codes(&v["signals"]).contains(&"consistency.os_user_agent".to_owned()),
                    "{case}: {}",
                    v["signals"]
                );
                assert!(relay(v).is_none(), "{case}");
            }
            assert_eq!(
                risk["bot_score"].as_u64(),
                Some(if beacons { 100 } else { 80 }),
                "{case}: {}",
                risk["reasons"]
            );
            assert_eq!(
                (&me["action"], &risk["final_action"]),
                (&json!("block"), &json!("review_block")),
                "{case}: {} / {}",
                me["reasons"],
                risk["reasons"]
            );
            assert_documented(&risk["signals"]);
        }
    }
}

#[tokio::test]
async fn a_foreign_syn_without_a_page_token_reads_the_address_page_in_both_scorers() {
    // A script that posts without the page's token: a Windows UA over a Linux
    // SYN, and a permission state no browser has (10, the client modality).
    // `/me` reads the decoys of the address's latest page load
    // (`honeypot_summary`), v21 alike (`apply_decoys_observed`). From an
    // address that was served no page the decoys speak against a rendering
    // browser: the SYN's 70 stays a block modality and both block. An address
    // whose page fetched its images leaves it undecided in both: challenge.
    let state = AppState::for_tests();
    let script = peer(69, 50_069);
    replay_handshake(&state, script, LINUX_CURRENT, 23_000);
    let tokenless = |visit: &Visit| {
        (
            patch(
                probe_client(visit),
                json!({"hp_token": null, "js": {"permission_anomaly": true}}),
            ),
            patch(
                probe_observation(visit),
                json!({"hp_token": null, "permission_anomaly": true}),
            ),
        )
    };
    // The page went to another address.
    let mut visit = Visit::start(&state, peer(70, 50_070), CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    visit.peer = script;
    for (what, me_action, v21_action) in [
        ("no page", "block", "review_block"),
        ("a rendered page", "challenge", "challenge"),
    ] {
        if what == "a rendered page" {
            visit = Visit::start(&state, script, CHROME_WINDOWS).await;
            visit.tiles_over_h3(&visit.browser_tiles()).await;
        }
        let (client, observation) = tokenless(&visit);
        let me = visit.me(Version::HTTP_2, &client).await;
        let risk = visit.observation(Version::HTTP_2, &observation).await;
        for v in [&me, &risk] {
            assert!(
                codes(&v["signals"]).contains(&"consistency.os_user_agent".to_owned()),
                "{what}: {}",
                v["signals"]
            );
        }
        assert_eq!(
            risk["bot_score"].as_u64(),
            Some(80),
            "{what}: {}",
            risk["reasons"]
        );
        assert_eq!(
            (&me["action"], &risk["final_action"]),
            (&json!(me_action), &json!(v21_action)),
            "{what}: {} / {}",
            me["reasons"],
            risk["reasons"]
        );
        assert_documented(&me["signals"]);
        assert_documented(&risk["signals"]);
    }
}

// ---------------------------------------------------------------------------
// The ClientHello each transport carried
// ---------------------------------------------------------------------------

fn fixture(hex: &str) -> Vec<u8> {
    hex::decode(hex.split_whitespace().collect::<String>()).unwrap()
}

/// Chrome 155's TCP ClientHello record (1791 B: two segments, one GRO frame).
fn chrome155_hello() -> Vec<u8> {
    fixture(include_str!("../tests/fixtures/chrome155_client_hello.hex"))
}

/// Firefox 158.0.1's TCP ClientHello record (1887 B).
fn firefox158_hello() -> Vec<u8> {
    fixture(include_str!(
        "../tests/fixtures/firefox158_client_hello.hex"
    ))
}

/// Full Chrome 155's TCP ClientHello record with `--cipher-suite-blacklist`:
/// nine of its 15 cipher suites.
fn chrome155_blacklist_hello() -> Vec<u8> {
    fixture(include_str!(
        "../tests/fixtures/chrome155_full_blacklist_client_hello.hex"
    ))
}

/// Python 3.13's `urllib` (OpenSSL 3.5) TCP ClientHello record: no GREASE,
/// no ALPN.
fn python313_hello() -> Vec<u8> {
    fixture(include_str!("../tests/fixtures/python313_client_hello.hex"))
}

/// curl 8.14.1's (OpenSSL 3.5) TCP ClientHello record.
fn curl814_hello() -> Vec<u8> {
    fixture(include_str!("../tests/fixtures/curl814_client_hello.hex"))
}

/// Safari 26.4's TCP ClientHello record on macOS (1533 B; testssl.sh capture,
/// random fields zeroed).
fn safari264_hello() -> Vec<u8> {
    fixture(include_str!(
        "../tests/fixtures/safari264_macos_client_hello.hex"
    ))
}

/// iOS Safari 27.0's WebSocket hello (`http/1.1` alone), one record.
fn safari270_ws_hello() -> Vec<u8> {
    fixture(include_str!(
        "../tests/fixtures/safari270_ios_ws_client_hello.hex"
    ))
}

/// The client's ClientHello on a new TCP connection to 443, as the listener's
/// tap reads it.
fn replay_hello(state: &AppState, client: SocketAddr, record: &[u8]) {
    crate::hello_tap::replay(&state.fp, client, record);
}

/// Chrome 155's QUIC first flight (two datagrams).
fn chrome155_quic_initials() -> Vec<Vec<u8>> {
    include_str!("../tests/fixtures/chrome155_quic_initials.hex")
        .lines()
        .map(fixture)
        .collect()
}

/// UDP datagrams from `client`'s port to 443, as the sniffer captures them.
fn replay_udp(state: &AppState, client: SocketAddr, datagrams: &[Vec<u8>]) {
    let IpAddr::V4(src) = client.ip() else {
        unreachable!()
    };
    for datagram in datagrams {
        let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .ipv4(src.octets(), SERVER_IP.octets(), 52)
            .udp(client.port(), 443);
        let mut frame = Vec::with_capacity(b.size(datagram.len()));
        b.write(&mut frame, datagram).unwrap();
        state.fp.ingest_ethernet(&frame, crate::behavior::now_us());
    }
}

/// The connection quinn opens for a first flight, named by its Initial's
/// Destination Connection ID.
fn orig_dst_cid(initial: &[u8]) -> h3_server::OrigDstCid {
    let dcid = crate::quic_fp::decrypt_initial_detailed(initial)
        .unwrap()
        .dcid;
    h3_server::OrigDstCid(quinn::ConnectionId::new(&dcid))
}

/// Chrome 155's QUIC first flight from `client`'s UDP port; returns the
/// connection quinn opens for it.
fn replay_quic_initials(state: &AppState, client: SocketAddr) -> h3_server::OrigDstCid {
    let initials = chrome155_quic_initials();
    replay_udp(state, client, &initials);
    orig_dst_cid(&initials[0])
}

/// The verdict `GET /` computes before any script runs, as the page handler
/// does (the page itself only draws the country flag from it).
fn first_paint(visit: &Visit) -> Value {
    let server = bot_score::collect_server_signals(
        &visit.state.fp,
        &visit.state.geo,
        &visit.state.asn,
        visit.peer,
        Version::HTTP_2,
        None,
        Some(visit.ua),
        visit.state.ip_used_h3(visit.peer.ip()),
        visit.state.honeypot.summary_for_ip(visit.peer.ip()),
        String::new(),
    );
    serde_json::to_value(bot_score::merge(server, None, false)).unwrap()
}

fn protocol_codes(signals: &Value) -> Vec<String> {
    codes(signals)
        .into_iter()
        .filter(|c| c.starts_with("protocol.") || c == "network.interception")
        .collect()
}

/// The probe's payload from a page that rendered: its worker saw the same
/// browser as the page.
fn rendered_client(visit: &Visit) -> Value {
    let windows = visit.ua.contains("Windows");
    let context = json!({"ua": visit.ua, "platform": if windows { "Win32" } else { "Linux x86_64" },
        "languages": ["en-US"], "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
    patch(
        probe_client(visit),
        json!({"contexts": {"reported": true, "main": context, "worker": context}}),
    )
}

#[tokio::test]
async fn an_h3_visit_does_not_read_a_tcp_hello_from_the_same_port_number() {
    let state = AppState::for_tests();
    let peer = peer(77, 50_077);
    let visit = Visit::start(&state, peer, CHROME_LINUX).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    // Another TCP connection that happens to use the UDP port number of this
    // visit's QUIC connection (another tab, a /ws socket, a CGNAT neighbour).
    replay_handshake(&state, peer, LINUX_CURRENT, 20_000);
    replay_hello(&state, peer, &chrome155_hello());
    let exact = state.fp.lookup_ja4_exact(peer.ip(), peer.port());
    assert!(exact.is_some());

    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(me["protocol"], "h3");
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    assert!(me["server"]["ja4"].is_null(), "{}", me["server"]["ja4"]);
    let risk = visit
        .observation(Version::HTTP_3, &probe_observation(&visit))
        .await;
    assert_eq!(protocol_codes(&risk["signals"]), Vec::<String>::new());
}

#[tokio::test]
async fn an_h2_visit_does_not_read_a_quic_hello_from_the_same_port_number() {
    let state = AppState::for_tests();
    let peer = peer(78, 50_078);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, peer, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let dcid = replay_quic_initials(&state, peer);
    let exact = state.fp.lookup_ja4q_exact(peer.ip(), peer.port(), &dcid.0);
    assert!(exact.is_some());

    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    assert!(me["server"]["ja4"].is_null(), "{}", me["server"]["ja4"]);
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!(protocol_codes(&risk["signals"]), Vec::<String>::new());
}

#[tokio::test]
async fn quic_and_tcp_hellos_sharing_a_port_number_are_not_an_alpn_mismatch() {
    // Chrome's QUIC hello, then its TCP hello from the same port number: an
    // h3 /me reads the JA4q, not the h2 hello as an h3 connection's.
    let state = AppState::for_tests();
    let client = peer(80, 50_080);
    let mut visit = Visit::start(&state, client, CHROME_WINDOWS).await;
    visit.quic_dcid = Some(replay_quic_initials(&state, client));
    replay_hello(&state, client, &chrome155_hello());
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        codes(&me["signals"]),
        ["coverage.os_fingerprint_missing"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["action"], "clean");
    assert!(
        me["server"]["ja4"]
            .as_str()
            .unwrap()
            .starts_with("q13d0311h3")
    );
    let risk = visit
        .observation(Version::HTTP_3, &probe_observation(&visit))
        .await;
    assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);

    // The other order, and the visit's /me on its TCP connection.
    let state = AppState::for_tests();
    let client = peer(81, 50_081);
    replay_handshake(&state, client, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, client, &chrome155_hello());
    let visit = Visit::start(&state, client, CHROME_WINDOWS).await;
    replay_quic_initials(&state, client);
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    assert!(
        me["server"]["ja4"]
            .as_str()
            .unwrap()
            .starts_with("t13d1516h2")
    );
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
}

#[tokio::test]
async fn a_later_flow_on_the_4_tuple_is_not_this_connections_hello() {
    // Chrome's own first flight, then its hello in short Initials of another
    // connection on the same 4-tuple (a DPI tool's fake, a connection a NAT
    // gave the port to): the sniffer completes the decoy last.
    let state = AppState::for_tests();
    let client = peer(94, 50_094);
    let mut visit = Visit::start(&state, client, CHROME_LINUX).await;
    visit.quic_hello = Some(tapped("chrome155_headless_shell"));
    let chrome = replay_quic_initials(&state, client);
    let decoy = [0xd5; 8];
    let short =
        crate::quic_fp::tests::unpadded_initials_of(&chrome155_quic_initials(), 700, &decoy);
    replay_udp(&state, client, &short);
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    async fn observed(visit: &Visit) -> Value {
        let body = probe_observation(visit).to_string().into_bytes();
        visit
            .post(Version::HTTP_3, "/api/fp/observation", body)
            .await
    }

    // Chrome's connection reads its own Initials, in both scorers.
    visit.quic_dcid = Some(chrome);
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    assert_eq!(me["server"]["quic_initial_valid"], true);
    let obs = observed(&visit).await;
    assert!(
        findings(&obs["risk"]["signals"]).is_empty(),
        "{}",
        obs["risk"]["signals"]
    );
    assert_eq!(
        obs["protocol_fp"]["components"]["ja4"],
        "q13d0311h3_55b375c5d22e_653d80c3fe9d"
    );

    // A connection named by the decoy's DCID reads the decoy's.
    visit.quic_dcid = Some(h3_server::OrigDstCid(quinn::ConnectionId::new(&decoy)));
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(protocol_codes(&me["signals"]), ["protocol.quic_initial"]);
    let obs = observed(&visit).await;
    assert_eq!(
        findings(&obs["risk"]["signals"]),
        ["protocol.quic_initial"],
        "{}",
        obs["risk"]["signals"]
    );
    assert_documented(&me["signals"]);
    assert_documented(&obs["risk"]["signals"]);

    // A connection whose Initials the capture missed takes neither: v21 has
    // no hello, `/me` its own connection's without the sniffer's checks.
    visit.quic_dcid = Some(h3_server::OrigDstCid(quinn::ConnectionId::new(&[0x5a; 8])));
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    assert_eq!(me["server"]["quic_initial_valid"], Value::Null);
    let obs = observed(&visit).await;
    assert!(findings(&obs["risk"]["signals"]).is_empty());
    assert_eq!(obs["protocol_fp"]["components"]["ja4"], Value::Null);
}

#[tokio::test]
async fn an_h3_verdict_carries_its_connections_quic_rtt() {
    let state = AppState::for_tests();
    let client = peer(93, 50_093);
    let mut visit = Visit::start(&state, client, CHROME_WINDOWS).await;
    visit.quic_rtt = Some(h3_server::QuicRtt {
        min_us: 31_200,
        smoothed_us: 33_900,
    });
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(
        me["server"]["quic_rtt_ms"],
        json!([31.2, 33.9]),
        "{}",
        me["server"]
    );
    // Not a TCP handshake: the SYN fields keep their meaning.
    assert_eq!(me["server"]["rtt_exact"], false);
    // GET /me has no /ws batch for it to stand in for.
    let first_paint = visit.h3(Method::GET, "/me", &[]).await;
    let first_paint: Value = serde_json::from_slice(&first_paint.body).unwrap();
    assert!(
        first_paint["server"]["quic_rtt_ms"].is_null(),
        "{}",
        first_paint["server"]
    );
    // A live re-POST's /ws handshake copies may have aged out.
    let live = visit
        .me(
            Version::HTTP_3,
            &patch(probe_client(&visit), json!({"live": true})),
        )
        .await;
    assert!(
        live["server"]["quic_rtt_ms"].is_null(),
        "{}",
        live["server"]
    );
    // An HTTP/2 request on the same visit has its own SYN or nothing.
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert!(me["server"]["quic_rtt_ms"].is_null(), "{}", me["server"]);
}

#[tokio::test]
async fn h3_me_ignores_a_tcp_syn_on_its_udp_port_number() {
    // A Linux TCP SYN whose port number is that of a Windows Chrome's QUIC
    // connection: another device behind the same address, or another socket.
    // Without /ws SYNs of its own page load, the h3 visit has no SYN. The 1 s
    // handshake makes the SYN's clock 24 Hz over an RTT the clock rule trusts.
    let state = AppState::for_tests();
    let client = peer(82, 50_082);
    replay_handshake(&state, client, LINUX_CLASSIC, 1_000_000);
    assert_eq!(
        state.fp.lookup_ts_freq(client.ip(), client.port()),
        Some(24)
    );
    let visit = Visit::start(&state, client, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_3, &probe_client(&visit)).await;
    assert_eq!(me["server"]["fp_exact"], false, "{}", me["server"]);
    assert_eq!(me["server"]["rtt_exact"], false);
    assert!(me["server"]["syn_ip"].is_null(), "{}", me["server"]);
    assert_eq!(
        codes(&me["signals"]),
        ["coverage.os_fingerprint_missing"],
        "{}",
        me["signals"]
    );
    let obs = visit
        .post(
            Version::HTTP_3,
            "/api/fp/observation",
            probe_observation(&visit).to_string().into_bytes(),
        )
        .await;
    assert!(obs["network_fp"]["components"]["syn_ip"].is_null());
    let risk = &obs["risk"];
    assert!(findings(&risk["signals"]).is_empty(), "{}", risk["signals"]);
    assert!(
        !codes(&risk["signals"]).contains(&"consistency.os_user_agent".to_owned()),
        "{}",
        risk["signals"]
    );
}

/// GoodbyeDPI's decoy ClientHello (517 B, no GREASE, SNI `www.w3.org`).
fn goodbyedpi_fake_hello() -> Vec<u8> {
    fixture(include_str!(
        "../tests/fixtures/goodbyedpi_fake_client_hello.hex"
    ))
}

/// A TCP data segment from a Windows `client` to 443, as the sniffer
/// captures it.
fn data_frame(client: SocketAddr, seq: u32, payload: &[u8]) -> Vec<u8> {
    let IpAddr::V4(src) = client.ip() else {
        unreachable!()
    };
    let b = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(src.octets(), SERVER_IP.octets(), 116)
        .tcp(client.port(), 443, seq, 1026)
        .ack(2_000)
        .psh();
    let mut frame = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut frame, payload).unwrap();
    frame
}

#[tokio::test]
async fn dpi_bypass_decoy_hello_is_not_scored() {
    // goodbyedpi.exe with no arguments, under Windows Chrome: a fake hello with
    // a broken checksum at the connection's next sequence number, the same fake
    // 10,000 bytes before it, then the real hello's first two bytes after the
    // rest. The kernel drops both fakes and puts the real bytes in order. The
    // fake's JA4 (no GREASE) would read on a rendered page as TLS interception,
    // +10 anonymity.
    let (fake, real) = (goodbyedpi_fake_hello(), chrome155_hello());
    let mut verdicts = Vec::new();
    for frames in [false, true] {
        let state = AppState::for_tests();
        let client = peer(90, 50_090);
        // The SYN's sequence number is 1,000.
        replay_handshake(&state, client, WINDOWS_CLASSIC, 23_000);
        // What the socket delivers. The sniffer lags the socket, so it gets
        // the frames after the listener has read the hello: a frame it still
        // parsed would overwrite the listener's record.
        replay_hello(&state, client, &real);
        if frames {
            let now = crate::behavior::now_us();
            let mut bad_sum = data_frame(client, 1_001, &fake);
            // TCP checksum: Ethernet (14) + IPv4 (20) + 16. GoodbyeDPI
            // subtracts one.
            let sum = u16::from_be_bytes([bad_sum[50], bad_sum[51]]).wrapping_sub(1);
            bad_sum[50..52].copy_from_slice(&sum.to_be_bytes());
            state.fp.ingest_ethernet(&bad_sum, now);
            let early = data_frame(client, 1_001u32.wrapping_sub(10_000), &fake);
            state.fp.ingest_ethernet(&early, now);
            for (seq, part) in [(1_003, &real[2..]), (1_001, &real[..2])] {
                let frame = data_frame(client, seq, part);
                state.fp.ingest_ethernet(&frame, now);
            }
        }
        let tap = state.fp.lookup_ja4_exact(client.ip(), client.port());
        assert!(tap.is_some_and(|r| r.ja4.starts_with("t13d1516h2_8daaf6152771")));
        let visit = Visit::start(&state, client, CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
        assert!(
            me["server"]["ja4"]
                .as_str()
                .is_some_and(|j| j.starts_with("t13d1516h2_8daaf6152771")),
            "{}",
            me["server"]["ja4"]
        );
        assert_eq!(
            protocol_codes(&me["signals"]),
            Vec::<String>::new(),
            "{}",
            me["signals"]
        );
        assert_documented(&me["signals"]);
        verdicts.push(me);
    }
    assert_eq!(verdicts[0]["anonymity"], verdicts[1]["anonymity"]);
    assert_eq!(
        codes(&verdicts[0]["signals"]),
        codes(&verdicts[1]["signals"])
    );
}

/// The `me_verdict` line the last `/me` on this thread logged, taken.
fn logged_me_verdict() -> String {
    crate::web_service::LOGGED_ME_VERDICT
        .take()
        .expect("a logged me_verdict line")
}

/// The `me_verdict` line of `client`'s `/me` over HTTP/2 from `visit`, with
/// the decoy record `/me` reads (its page token's, if `body` carries one).
fn me_verdict_line(visit: &Visit, client: SocketAddr, body: &Value) -> String {
    let report: bot_score::ClientSignals = serde_json::from_value(body.clone()).unwrap();
    let server = bot_score::collect_server_signals(
        &visit.state.fp,
        &visit.state.geo,
        &visit.state.asn,
        client,
        Version::HTTP_2,
        None,
        Some(visit.ua),
        visit.state.ip_used_h3(client.ip()),
        crate::web_service::honeypot_summary(&visit.state, Some(&report), client.ip()),
        String::new(),
    );
    let verdict = bot_score::merge(server, Some(&report), true);
    crate::web_service::me_verdict_line(&verdict, false).unwrap()
}

#[tokio::test]
async fn a_hello_over_records_or_after_an_alert_is_judged_as_one_record() {
    // Firefox's hello under a rendered Windows Chrome page: another TLS stack
    // on the path, so interception. Split over records (OpenSSL's
    // -max_send_frag, ByeDPI's --tlsrec) or sent after a warning alert,
    // which rustls lets pass, it is judged the same.
    let record = firefox158_hello();
    let mut split = Vec::new();
    for body in record[5..].chunks(512) {
        split.extend([0x16, 0x03, 0x01]);
        split.extend((body.len() as u16).to_be_bytes());
        split.extend(body);
    }
    let warning = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a];
    let want = crate::tls_fp::ja4(&crate::tls_fp::parse_client_hello(&record).unwrap()).0;
    for (n, hello) in [split, [&warning[..], &record].concat()]
        .into_iter()
        .enumerate()
    {
        let state = AppState::for_tests();
        let client = peer(91, 50_091 + n as u16);
        replay_handshake(&state, client, WINDOWS_CLASSIC, 23_000);
        replay_hello(&state, client, &hello);
        let visit = Visit::start(&state, client, CHROME_WINDOWS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let body = rendered_client(&visit);
        let me = visit.me(Version::HTTP_2, &body).await;
        assert_eq!(me["server"]["ja4"], want.as_str(), "{n}");
        assert_eq!(me["server"]["ja4_exact"], true);
        assert_eq!(
            findings(&me["signals"]),
            ["network.interception"],
            "{}",
            me["signals"]
        );
        assert_documented(&me["signals"]);
        let line = me_verdict_line(&visit, client, &body);
        assert!(
            line.contains(" ja4=exact tls_relay=-/- tls_issues="),
            "{line}"
        );

        // Another connection from the address, whose hello was not read:
        // the address's last one stands in, and the line says so.
        let other = peer(91, 50_191 + n as u16);
        let line = me_verdict_line(&visit, other, &body);
        assert!(line.contains(" ja4=fallback "), "{line}");
    }
    // No hello at all: logged, not scored.
    let state = AppState::for_tests();
    let client = peer(92, 50_092);
    replay_handshake(&state, client, WINDOWS_CLASSIC, 23_000);
    let visit = Visit::start(&state, client, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let body = rendered_client(&visit);
    let me = visit.me(Version::HTTP_2, &body).await;
    assert!(me["server"]["ja4"].is_null());
    assert!(findings(&me["signals"]).is_empty(), "{}", me["signals"]);
    let line = me_verdict_line(&visit, client, &body);
    assert!(
        line.contains(" ja4=none tls_relay=-/- tls_issues=- "),
        "{line}"
    );
}

#[tokio::test]
async fn another_tls_stack_under_a_rendered_chrome_page_is_interception() {
    // A Firefox ClientHello under a Chrome UA: the cipher set is Chromium's,
    // but there is no GREASE, which BoringSSL always sends. With the page
    // rendered and the worker agreeing it is the path (an inspecting proxy
    // re-originating TLS), not the browser.
    let state = AppState::for_tests();
    let proxied = peer(79, 50_079);
    replay_handshake(&state, proxied, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, proxied, &firefox158_hello());
    let visit = Visit::start(&state, proxied, CHROME_WINDOWS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_eq!(me["signals"][0]["axis"], "anonymity");
    assert_eq!(me["action"], "clean");
    assert_documented(&me["signals"]);

    // Without a rendering engine behind it (not one of the page's images
    // fetched), the same ClientHello is the client's own stack. One image
    // still loading would not do: the CSS beacon shows the page rendered.
    let own = peer(80, 50_080);
    replay_handshake(&state, own, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, own, &firefox158_hello());
    let visit = Visit::start(&state, own, CHROME_WINDOWS).await;
    let required = visit.required_tiles();
    let fetched: Vec<u8> = visit
        .browser_tiles()
        .into_iter()
        .filter(|n| !required.contains(n))
        .collect();
    visit.tiles_over_h3(&fetched).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    let tls = me["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["code"] == "protocol.tls_fingerprint")
        .unwrap_or_else(|| panic!("{}", me["signals"]));
    assert_eq!(tls["axis"], "automation");
    assert!(!codes(&me["signals"]).contains(&"network.interception".to_owned()));
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_chrome_offering_fewer_suites_is_not_another_tls_stack() {
    // Full Chrome 155 with `--cipher-suite-blacklist` (or a policy) offers
    // nine of its 15 suites: a cipher hash no reference has, the same stack.
    let state = AppState::for_tests();
    let fewer = peer(96, 50_096);
    replay_handshake(&state, fewer, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, fewer, &chrome155_blacklist_hello());
    let visit = Visit::start(&state, fewer, CHROME_WINDOWS).await;
    let paint = first_paint(&visit);
    assert_eq!(paint["server"]["ja4_exact"], true);
    let ja4 = paint["server"]["ja4"].as_str().unwrap();
    assert_eq!(ja4, "t13d0918h2_f91f431d341e_4980c97edce0");
    assert_eq!(protocol_codes(&paint["signals"]), Vec::<String>::new());
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(findings(&me["signals"]), Vec::<String>::new());

    // Chrome's own hello with one suite Chromium never offers (Go's 0xc009
    // in front): another stack's list, and behind a rendered page the path's.
    let state = AppState::for_tests();
    let more = peer(97, 50_097);
    replay_handshake(&state, more, WINDOWS_CLASSIC, 23_000);
    let hello = crate::tls_fp::with_ciphers_prepended(&chrome155_hello(), &[0xc009]);
    replay_hello(&state, more, &hello);
    let visit = Visit::start(&state, more, CHROME_WINDOWS).await;
    let paint = first_paint(&visit);
    assert!(
        paint["server"]["ja4"]
            .as_str()
            .unwrap()
            .starts_with("t13d1616h2_"),
        "{}",
        paint["server"]
    );
    assert_eq!(
        protocol_codes(&paint["signals"]),
        ["protocol.tls_fingerprint"],
        "{}",
        paint["signals"]
    );
    assert!(
        paint["reasons"][0]
            .as_str()
            .is_some_and(|r| r.starts_with("TLS ClientHello is not Chromium's")),
        "{}",
        paint["reasons"]
    );
    assert_documented(&paint["signals"]);
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn another_tls_library_under_a_firefox_ua_is_a_tls_finding() {
    // Through the sniffer: Chromium's hello carries ALPS, OpenSSL's has no
    // record_size_limit, and NSS sends the one and never the other.
    for (n, hello, mark) in [
        (87, chrome155_hello(), "ALPS"),
        (88, curl814_hello(), "record_size_limit"),
    ] {
        let state = AppState::for_tests();
        let peer = peer(n, 50_000 + u16::from(n));
        replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
        replay_hello(&state, peer, &hello);
        let visit = Visit::start(&state, peer, FIREFOX_WINDOWS).await;
        let paint = first_paint(&visit);
        assert_eq!(paint["server"]["ja4_exact"], true);
        assert_eq!(
            protocol_codes(&paint["signals"]),
            ["protocol.tls_fingerprint"],
            "{mark}: {}",
            paint["signals"]
        );
        assert!(
            paint["reasons"][0].as_str().is_some_and(|r| r
                .starts_with("TLS ClientHello is not Firefox's")
                && r.contains(mark)),
            "{}",
            paint["reasons"]
        );
        assert_documented(&paint["signals"]);

        // A Firefox that rendered the page, behind TLS inspection.
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["network.interception"],
            "{mark}: {}",
            me["signals"]
        );
        assert_documented(&me["signals"]);
    }
}

/// The v21 body of a Mac Safari whose worker answered.
fn safari_observation(visit: &Visit) -> Value {
    patch(
        probe_observation(visit),
        json!({"platform": "MacIntel", "gpu": "Apple GPU", "uach": "", "uach_platform": "",
               "webgpu_vendor": ""}),
    )
}

#[tokio::test]
async fn a_foreign_tls_stack_is_the_same_finding_in_both_scorers() {
    // curl's ClientHello through the sniffer under a Chrome, a Safari and a
    // Firefox UA (no GREASE or another cipher set; no record_size_limit):
    // `/me` and v21 name the same stack finding. Behind a page that
    // rendered, both read it as a TLS-inspecting proxy.
    type Body = fn(&Visit) -> Value;
    let cases: [(u8, &str, Stack, Body, Body); 3] = [
        (
            217,
            CHROME_WINDOWS,
            WINDOWS_CLASSIC,
            rendered_client,
            probe_observation,
        ),
        (
            218,
            SAFARI,
            Stack::Darwin,
            safari_client,
            safari_observation,
        ),
        (
            219,
            FIREFOX_WINDOWS,
            WINDOWS_CLASSIC,
            rendered_client,
            probe_observation,
        ),
    ];
    for (n, ua, stack, client, observation) in cases {
        let state = AppState::for_tests();
        let peer = peer(n, 50_000 + u16::from(n));
        replay_handshake(&state, peer, stack, 23_000);
        replay_hello(&state, peer, &curl814_hello());
        let visit = Visit::start(&state, peer, ua).await;
        let me = visit.me(Version::HTTP_2, &client(&visit)).await;
        let risk = visit
            .observation(Version::HTTP_2, &observation(&visit))
            .await;
        let tls = signal(&me, "protocol.tls_fingerprint");
        let v21 = signal(&risk, "protocol.tls_fingerprint");
        assert_eq!(tls["message"], v21["message"], "{ua}");
        assert_eq!(v21["axis"], "automation");
        assert_eq!(
            risk["protocol_mismatch_score"], 30,
            "{ua}: {}",
            risk["reasons"]
        );
        assert_documented(&risk["signals"]);

        // The page's decoys show a CSS engine laid it out.
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &client(&visit)).await;
        assert_eq!(
            findings(&me["signals"]),
            ["network.interception"],
            "{ua}: {}",
            me["signals"]
        );
        let risk = visit
            .observation(Version::HTTP_2, &observation(&visit))
            .await;
        assert_eq!(
            protocol_codes(&risk["signals"]),
            ["network.interception"],
            "{ua}: {}",
            risk["signals"]
        );
        assert_eq!(risk["bot_score"], 0, "{ua}: {}", risk["reasons"]);
        assert_eq!(signal(&risk, "network.interception")["axis"], "anonymity");
        assert!(
            risk["anonymity_flags"]
                .as_array()
                .unwrap()
                .contains(&json!("TLS interception")),
            "{}",
            risk["anonymity_flags"]
        );
        assert_documented(&risk["signals"]);

        // Neither OPFS nor WebRTC: `/me`'s OPFS rule keeps the stack finding
        // under a Chrome or Firefox UA, and v21's capability rule with it;
        // Safari is held to neither, so both read the path.
        let bare = patch(
            client(&visit),
            json!({"storage": {"opfs": false, "samples": 0, "error": "no_opfs"},
                   "webrtc": {"supported": false, "gathered": false}}),
        );
        let me = visit.me(Version::HTTP_2, &bare).await;
        let bare = patch(
            observation(&visit),
            json!({"capabilities": "000", "storage_capability": "000"}),
        );
        let risk = visit.observation(Version::HTTP_2, &bare).await;
        let expected = if ua == SAFARI {
            "network.interception"
        } else {
            "protocol.tls_fingerprint"
        };
        for verdict in [&me, &risk] {
            assert_eq!(
                protocol_codes(&verdict["signals"]),
                [expected],
                "{ua}: {}",
                verdict["signals"]
            );
        }

        // A worker that never answered is no rendered page for either.
        let silent = patch(observation(&visit), json!({"media_codecs_worker": ""}));
        let risk = visit.observation(Version::HTTP_2, &silent).await;
        assert_eq!(
            protocol_codes(&risk["signals"]),
            ["protocol.tls_fingerprint"],
            "{ua}: {}",
            risk["signals"]
        );
    }
}

#[tokio::test]
async fn a_foreign_transport_stack_is_the_same_finding_in_both_scorers() {
    // The rest of the stack under a Chrome UA: curl's HTTP/2 preface over TCP;
    // over HTTP/3 quinn's QUIC hello and request preface, and curl_cffi
    // chrome150's sorted QUIC hello. `/me` and v21 name the same finding at the
    // same points; behind a page that rendered, both read it as a proxy's
    // stack.
    let curl_h2 = crate::stack_fp::tests::preface(&[(3, 100), (4, 33_554_432)], &[2, 4, 7, 1]);
    type Case<'a> = (
        u8,
        Version,
        Option<&'a [u8]>,
        Option<&'a str>,
        Option<&'a str>,
        &'a str,
        u64,
    );
    let cases: [Case; 3] = [
        (
            221,
            Version::HTTP_2,
            Some(&curl_h2),
            None,
            None,
            "protocol.h2_fingerprint",
            25,
        ),
        (
            222,
            Version::HTTP_3,
            None,
            Some("quinn0.11"),
            Some("quinn0.11"),
            "protocol.h3_fingerprint",
            30,
        ),
        (
            223,
            Version::HTTP_3,
            None,
            Some("curlcffi0163_chrome150"),
            None,
            "protocol.quic_fingerprint",
            45,
        ),
    ];
    for (n, version, h2, hello, h3, code, points) in cases {
        let state = AppState::for_tests();
        let mut visit = Visit::start(&state, peer(n, 50_000 + u16::from(n)), CHROME_WINDOWS).await;
        visit.tcp_prefix = h2.map(crate::stack_fp::ConnPrefix::of);
        visit.quic_hello = hello.map(tapped);
        visit.preface = h3.map(preface);
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        // No worker in either report: the client's own stack.
        let me = visit.me(version, &probe_client(&visit)).await;
        let silent = patch(
            probe_observation(&visit),
            json!({"media_codecs_worker": ""}),
        );
        let risk = visit.observation(version, &silent).await;
        for verdict in [&me, &risk] {
            assert_eq!(
                findings(&verdict["signals"]),
                [code],
                "{code}: {}",
                verdict["signals"]
            );
        }
        assert_eq!(
            signal(&me, code)["message"],
            signal(&risk, code)["message"],
            "{code}"
        );
        assert_eq!(signal(&risk, code)["axis"], "automation");
        assert_eq!(
            (
                me["score"].as_u64(),
                risk["protocol_mismatch_score"].as_u64()
            ),
            (Some(points), Some(points)),
            "{code}"
        );
        assert_documented(&risk["signals"]);

        // A page that rendered, with an agreeing worker: the path.
        let me = visit.me(version, &rendered_client(&visit)).await;
        let risk = visit.observation(version, &probe_observation(&visit)).await;
        for verdict in [&me, &risk] {
            assert_eq!(
                findings(&verdict["signals"]),
                ["network.interception"],
                "{code}: {}",
                verdict["signals"]
            );
        }
        assert_eq!(
            signal(&me, "network.interception")["message"],
            signal(&risk, "network.interception")["message"],
            "{code}"
        );
        assert_eq!(risk["bot_score"], 0, "{code}: {}", risk["reasons"]);
        assert_documented(&risk["signals"]);
    }
}

#[tokio::test]
async fn an_rc4_offer_under_a_firefox_ua_is_a_tls_finding() {
    // Firefox 158's own hello with RC4-SHA in front: NSS's marks are intact,
    // the cipher list gives it away.
    let state = AppState::for_tests();
    let peer = peer(89, 50_089);
    replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
    let hello = crate::tls_fp::with_ciphers_prepended(&firefox158_hello(), &[0x0005]);
    replay_hello(&state, peer, &hello);
    let visit = Visit::start(&state, peer, FIREFOX_WINDOWS).await;
    let paint = first_paint(&visit);
    assert_eq!(paint["server"]["tls_legacy_suites"], 1);
    assert_eq!(
        protocol_codes(&paint["signals"]),
        ["protocol.tls_fingerprint"],
        "{}",
        paint["signals"]
    );
    assert!(
        paint["reasons"][0].as_str().is_some_and(|r| r
            .starts_with("TLS ClientHello offers cipher suites no current browser sends (RC4)")),
        "{}",
        paint["reasons"]
    );
    assert_documented(&paint["signals"]);

    // A Firefox that rendered the page, behind a box that offers RC4.
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    assert_eq!(
        findings(&me["signals"]),
        ["network.interception"],
        "{}",
        me["signals"]
    );
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_hello_past_the_ja4_r_bound_is_judged_by_its_whole_list() {
    // 31,000 more suites behind the one a rule catches: a 64 KiB hello whose
    // `ja4_r` is not kept, and still the finding.
    let padded = |hello: Vec<u8>, suite: u16| {
        let suites: Vec<u16> = std::iter::once(suite)
            .chain(std::iter::repeat_n(0x1301, 31_000))
            .collect();
        crate::tls_fp::with_ciphers_prepended(&hello, &suites)
    };
    for (n, ua, hello, reason) in [
        (
            215,
            FIREFOX_WINDOWS,
            padded(firefox158_hello(), 0x0005),
            "TLS ClientHello offers cipher suites no current browser sends (RC4)",
        ),
        (
            216,
            CHROME_WINDOWS,
            padded(chrome155_hello(), 0xc009),
            "TLS ClientHello is not Chromium's",
        ),
    ] {
        assert!(hello.len() > 62_000, "{}", hello.len());
        let state = AppState::for_tests();
        let peer = peer(n, 50_000 + u16::from(n));
        replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
        replay_hello(&state, peer, &hello);
        let visit = Visit::start(&state, peer, ua).await;
        let paint = first_paint(&visit);
        assert_eq!(paint["server"]["ja4_exact"], true);
        assert_eq!(
            protocol_codes(&paint["signals"]),
            ["protocol.tls_fingerprint"],
            "{ua}: {}",
            paint["signals"]
        );
        assert!(
            paint["reasons"][0]
                .as_str()
                .is_some_and(|r| r.starts_with(reason)),
            "{}",
            paint["reasons"]
        );

        let (status, _, body) = visit
            .tcp(Method::GET, "/api/fp/server-observed", Vec::new())
            .await;
        assert_eq!(status, StatusCode::OK);
        let observed: Value = serde_json::from_slice(&body).unwrap();
        let so = &observed["server_observed"];
        assert!(
            so["ja4"].as_str().is_some_and(|j| j.starts_with("t13d99")),
            "{so}"
        );
        assert_eq!(so["ja4_r"], Value::Null);
        assert!(body.len() < 4096, "{} bytes", body.len());
    }
}

#[tokio::test]
async fn safaris_own_tcp_hello_is_not_a_finding() {
    // Through the sniffer and `collect_server_signals`, so every field a rule
    // reads from the hello is filled. Its 20 suites include 3DES (0x000a,
    // 0xc008, 0xc012), which every Safari 13-26.4 offers, so
    // the cipher rule must not read them as a finding.
    const SAFARI_MACOS: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
    let state = AppState::for_tests();
    let peer = peer(83, 50_083);
    replay_handshake(&state, peer, Stack::Darwin, 23_000);
    replay_hello(&state, peer, &safari264_hello());
    let visit = Visit::start(&state, peer, SAFARI_MACOS).await;
    let paint = first_paint(&visit);
    assert_eq!(paint["server"]["final_label"], "DARWIN_OK");
    assert_eq!(
        paint["server"]["ja4"],
        "t13d2013h2_a09f3c656075_7f0f34a4126d"
    );
    assert_eq!(protocol_codes(&paint["signals"]), Vec::<String>::new());
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());

    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let mac = json!({"ua": SAFARI_MACOS, "platform": "MacIntel", "languages": ["en-US"],
        "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
    let client = patch(
        probe_client(&visit),
        json!({"js": {"platform": "MacIntel", "ua_data_platform": null},
               "contexts": {"reported": true, "main": mac, "worker": mac}}),
    );
    let me = visit.me(Version::HTTP_2, &client).await;
    assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new());
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn safaris_own_http1_hello_is_not_a_finding() {
    // Safari sends `/me` over HTTP/1.1, on a hello offering http/1.1 alone,
    // after it gives up h2 on a host: its WebSocket hello (here 27.0's, the
    // same JA4 as 26.0's). That is no other TLS stack (30) and, on the rendered
    // page, no interception.
    const SAFARI_MACOS: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
    let state = AppState::for_tests();
    let peer = peer(87, 50_087);
    replay_handshake(&state, peer, Stack::Darwin, 23_000);
    replay_hello(&state, peer, &safari270_ws_hello());
    let visit = Visit::start(&state, peer, SAFARI_MACOS).await;
    visit.tiles_over_h3(&visit.browser_tiles()).await;
    let mac = json!({"ua": SAFARI_MACOS, "platform": "MacIntel", "languages": ["en-US"],
        "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
    let unrendered = patch(
        probe_client(&visit),
        json!({"js": {"platform": "MacIntel", "ua_data_platform": null}}),
    );
    let rendered = patch(
        unrendered.clone(),
        json!({"contexts": {"reported": true, "main": mac, "worker": mac}}),
    );
    for client in [unrendered, rendered] {
        let me = visit.me(Version::HTTP_11, &client).await;
        assert_eq!(me["protocol"], "h1");
        assert_eq!(me["server"]["final_label"], "DARWIN_OK");
        assert_eq!(me["server"]["ja4"], "t13d2013h1_a09f3c656075_7f0f34a4126d");
        assert_eq!(me["server"]["ja4_exact"], true);
        assert_eq!(
            protocol_codes(&me["signals"]),
            Vec::<String>::new(),
            "{}",
            me["signals"]
        );
        assert_documented(&me["signals"]);
    }
}

/// An HTTP/3 page load from iOS Safari 27.0: its QUIC hello and its three `/ws`
/// hellos as an iPhone sends them, then another stack's in either place; under
/// a macOS Safari UA, whose hellos were never captured, neither is judged.
#[tokio::test]
async fn an_http3_safari_visit_is_judged_by_its_quic_and_websocket_hellos() {
    const IPHONE: &str = crate::stack_fp::captured::IPHONE_SAFARI_27;
    const MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15";
    let me_as = |ua: &'static str, hellos: [Vec<u8>; 3], quic: &'static str| async move {
        let mut visit = visit_with_websocket_hellos(ua, Stack::Darwin, hellos.map(Some)).await;
        visit.quic_hello = Some(tapped(quic));
        let js = if ua == IPHONE {
            json!({"js": {"platform": "iPhone", "ua_data_platform": null, "max_touch_points": 5}})
        } else {
            json!({"js": {"platform": "MacIntel", "ua_data_platform": null}})
        };
        let client = patch(probe_client(&visit), js);
        let me = visit.me(Version::HTTP_3, &client).await;
        assert_eq!(me["protocol"], "h3");
        assert_eq!(me["server"]["p0f_label"], "DARWIN_OK", "{}", me["server"]);
        assert_documented(&me["signals"]);
        me
    };
    let me = |hellos, quic| me_as(IPHONE, hellos, quic);
    let ws = safari270_ws_hello();
    let own = me([ws.clone(), ws.clone(), ws.clone()], "safari270_ios").await;
    assert_eq!(
        own["server"]["sibling_hello"]["ja4"],
        "t13d2013h1_a09f3c656075_7f0f34a4126d"
    );
    assert_eq!(own["server"]["quic_tp"], "g0v0r0");
    assert_eq!(own["server"]["quic_stack"], Value::Null);
    assert_eq!(
        protocol_codes(&own["signals"]),
        Vec::<String>::new(),
        "{}",
        own["signals"]
    );

    // curl_cffi's safari260_ios target over HTTP/3: Safari's JA4q and
    // extension order, no GREASE.
    let cffi = me([ws.clone(), ws.clone(), ws], "curlcffi0163_safari260ios").await;
    assert_eq!(
        protocol_codes(&cffi["signals"]),
        ["protocol.quic_fingerprint"],
        "{}",
        cffi["signals"]
    );
    assert!(
        signal(&cffi, "protocol.quic_fingerprint")["message"]
            .as_str()
            .unwrap()
            .starts_with("QUIC ClientHello is not WebKit's")
    );

    // Chrome's `/ws` hellos under Safari's UA: another cipher set.
    let [full, resumed] = crate::stack_fp::captured::CHROME155_WS.map(fixture);
    let chrome = me(
        [full.clone(), resumed.clone(), resumed.clone()],
        "safari270_ios",
    )
    .await;
    assert_eq!(
        protocol_codes(&chrome["signals"]),
        ["protocol.tls_fingerprint"],
        "{}",
        chrome["signals"]
    );

    // macOS Safari: both in another stack's shape, neither judged.
    let mac = me_as(
        MAC,
        [full, resumed.clone(), resumed],
        "curlcffi0163_safari260ios",
    )
    .await;
    assert_eq!(mac["server"]["sibling_hello"], Value::Null);
    assert_eq!(mac["server"]["quic_stack"], Value::Null);
    assert_eq!(
        protocol_codes(&mac["signals"]),
        Vec::<String>::new(),
        "{}",
        mac["signals"]
    );
}

#[tokio::test]
async fn a_relay_in_front_of_safaris_own_hello_keeps_its_ja4_out_of_the_log() {
    // A TCP-terminating relay (iCloud Private Relay's egress) in front of
    // Safari's own TLS: a Linux SYN under a Mac UA, a relay finding with
    // nothing flagged in the hello. The JA4 is logged only when
    // the TLS or HTTP/2 stack was flagged, as it is once the relay
    // re-originates TLS (then one interception finding names both stacks).
    const SAFARI_MACOS: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
    let state = AppState::for_tests();
    for (n, hello, code, note) in [
        (84, safari264_hello(), "network.tcp_relay", ""),
        (
            85,
            chrome155_hello(),
            "network.interception",
            " ja4=t13d1516h2_8daaf6152771_806a8c22fdea safari=26.0",
        ),
    ] {
        let peer = peer(n, 50_000 + u16::from(n));
        replay_handshake(&state, peer, LINUX_CLASSIC, 23_000);
        replay_hello(&state, peer, &hello);
        let visit = Visit::start(&state, peer, SAFARI_MACOS).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let mac = json!({"ua": SAFARI_MACOS, "platform": "MacIntel", "languages": ["en-US"],
            "hardware_concurrency": 8, "timezone": "Europe/Berlin"});
        let client = patch(
            probe_client(&visit),
            json!({"js": {"platform": "MacIntel", "ua_data_platform": null},
                   "contexts": {"reported": true, "main": mac, "worker": mac}}),
        );
        let me = visit.me(Version::HTTP_2, &client).await;
        assert_eq!(me["server"]["final_label"], "OS_MISMATCH");
        assert_eq!(findings(&me["signals"]), [code], "{}", me["signals"]);
        let signals: Vec<_> = me["signals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| bot_score::detection_signal(s["message"].as_str().unwrap()))
            .collect();
        assert_eq!(
            crate::web_service::webkit_stack_note(
                Some(SAFARI_MACOS),
                me["server"]["ja4"].as_str(),
                me["server"]["ja4_exact"].as_bool().unwrap(),
                &signals
            ),
            note,
            "{}",
            me["signals"]
        );
    }
}

/// v21's `protocol_fp.components.tls_marks` for this visit's observation.
async fn observed_tls_marks(visit: &Visit, version: Version) -> Value {
    let body = probe_observation(visit).to_string().into_bytes();
    let obs = visit.post(version, "/api/fp/observation", body).await;
    obs["protocol_fp"]["components"]["tls_marks"].clone()
}

#[tokio::test]
async fn tls_marks_are_the_connections_own_hello_only() {
    let state = AppState::for_tests();
    let own = peer(86, 50_086);
    replay_handshake(&state, own, WINDOWS_CLASSIC, 23_000);
    replay_hello(&state, own, &chrome155_hello());
    let visit = Visit::start(&state, own, CHROME_WINDOWS).await;
    let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
    assert_eq!(me["server"]["ja4_exact"], true);
    assert_eq!(me["server"]["tls_marks"], 34, "ALPS 0x44cd, brotli");
    assert_eq!(
        observed_tls_marks(&visit, Version::HTTP_2).await,
        json!(["alps_new", "cc_brotli"])
    );

    // Another connection of the address, its hello missed: the per-IP JA4
    // is shown, its marks are not.
    let other = Visit::start(&state, peer(86, 50_087), CHROME_WINDOWS).await;
    let me = other.me(Version::HTTP_2, &probe_client(&other)).await;
    assert_eq!(me["server"]["ja4_exact"], false);
    assert!(me["server"]["ja4"].is_string());
    assert!(me["server"]["tls_marks"].is_null());
    assert!(observed_tls_marks(&other, Version::HTTP_2).await.is_null());

    // Over HTTP/3 /me reads the connection's own QUIC hello; v21 keeps the
    // sniffer's view, which has no exact record here.
    let mut quic = Visit::start(&state, peer(86, 50_088), FIREFOX_WINDOWS).await;
    quic.quic_hello = Some(tapped("firefox158"));
    let me = quic.me(Version::HTTP_3, &probe_client(&quic)).await;
    assert_eq!(
        me["server"]["tls_marks"], 124,
        "RSL, DC, zlib, brotli, zstd"
    );
    assert!(observed_tls_marks(&quic, Version::HTTP_3).await.is_null());
}

#[tokio::test]
async fn browsers_own_tcp_hellos_are_not_findings() {
    for (n, ua, hello) in [
        (81, CHROME_WINDOWS, chrome155_hello()),
        (82, FIREFOX_WINDOWS, firefox158_hello()),
    ] {
        let state = AppState::for_tests();
        let peer = peer(n, 50_000 + u16::from(n));
        replay_handshake(&state, peer, WINDOWS_CLASSIC, 23_000);
        replay_hello(&state, peer, &hello);
        let visit = Visit::start(&state, peer, ua).await;
        let paint = first_paint(&visit);
        assert!(paint["server"]["ja4"].is_string(), "{ua}: no JA4 captured");
        assert_eq!(
            protocol_codes(&paint["signals"]),
            Vec::<String>::new(),
            "{ua}"
        );
        let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        let me: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new(), "{ua}");

        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
        assert_eq!(protocol_codes(&me["signals"]), Vec::<String>::new(), "{ua}");
        let risk = visit
            .observation(Version::HTTP_2, &probe_observation(&visit))
            .await;
        assert_eq!(
            protocol_codes(&risk["signals"]),
            Vec::<String>::new(),
            "{ua}"
        );
    }
}

// ---------------------------------------------------------------------------
// L3-VPN signals: an old kernel's TCP clock, the ICMP echo leg
// ---------------------------------------------------------------------------

const FIREFOX_LINUX: &str =
    "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0";

/// One page load from 127.0.0.1 under `ua`. Its own TCP connection (`own`
/// ticks; `None`: no SYN, as over HTTP/3) and its three `/ws` connections
/// (`ws` ticks) replay `stack` handshakes of `rtt_ms` whose ACKs carry the
/// SYN's TSval plus their ticks. The own SYN is in place before the page
/// renders; its port is outside the ephemeral range, so no `/ws` connection
/// takes it.
async fn clocked_page(
    state: &AppState,
    ua: &'static str,
    stack: Stack,
    rtt_ms: u64,
    own: Option<u32>,
    ws: [u32; 3],
) -> Visit {
    let own = own.map(|ticks| (rtt_ms, ticks));
    clocked_page_over(state, ua, stack, own, ws.map(|ticks| (rtt_ms, ticks))).await
}

/// [`clocked_page`] whose connections each take their own handshake RTT:
/// `(rtt_ms, ticks)` for the own one and for each `/ws` one.
async fn clocked_page_over(
    state: &AppState,
    ua: &'static str,
    stack: Stack,
    own: Option<(u64, u32)>,
    ws: [(u64, u32); 3],
) -> Visit {
    let peer = SocketAddr::from(([127, 0, 0, 1], 61_123));
    if let Some((rtt_ms, ticks)) = own {
        replay_handshake_ticks(state, peer, stack, rtt_ms * 1000, ticks);
    }
    let visit = Visit::start(state, peer, ua).await;
    let server = serve_loopback(state).await;
    let next = std::sync::atomic::AtomicUsize::new(0);
    let syn = |client: SocketAddr| {
        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (rtt_ms, ticks) = ws[i];
        replay_handshake_ticks(state, client, stack, rtt_ms * 1000, ticks);
    };
    let (token, zero) = (visit.token.as_str(), std::time::Duration::ZERO);
    let (a, b, c) = tokio::join!(
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
        ws_rtt_session_from(server, token, zero, syn),
    );
    assert!(a.is_some() && b.is_some() && c.is_some());
    visit
}

/// The probe's report from an x86-64 desktop Linux: `Linux x86_64`, no touch
/// points (`probe_client`), and UA-CH architecture `x86`.
fn desktop_linux_client(visit: &Visit) -> Value {
    patch(probe_client(visit), json!({"uach": "x86:64::"}))
}

/// The `me_verdict` line `POST /me` over `version` logs for `body`, with
/// the page load's `/ws` batch applied as both handlers apply it.
fn logged_line(visit: &Visit, version: Version, body: &Value) -> String {
    let mut server = bot_score::collect_server_signals(
        &visit.state.fp,
        &visit.state.geo,
        &visit.state.asn,
        visit.peer,
        version,
        None,
        Some(visit.ua),
        true,
        visit.state.honeypot.summary_for_ip(visit.peer.ip()),
        String::new(),
    );
    let client: bot_score::ClientSignals = serde_json::from_value(body.clone()).unwrap();
    crate::web_service::apply_app_rtt(&visit.state, &mut server, client.hp_token.as_deref());
    let verdict = bot_score::merge(server, Some(&client), true);
    crate::web_service::me_verdict_line(&verdict, false).unwrap()
}

fn has(verdict: &Value, code: &str) -> bool {
    codes(&verdict["signals"]).iter().any(|c| c == code)
}

#[tokio::test]
async fn a_desktop_linux_chrome_behind_an_old_kernel_relay_gets_the_relay_flag() {
    // An exit on a pre-4.13 kernel 240 ms away: its SYNs tick at 100 Hz, 24
    // ticks over each handshake.
    let state = AppState::for_tests();
    let visit = clocked_page(&state, CHROME_LINUX, LINUX_CURRENT, 240, Some(24), [24; 3]).await;
    let body = desktop_linux_client(&visit);
    let me = visit.me(Version::HTTP_2, &body).await;
    let s = &me["server"];
    assert_eq!(
        (
            &s["tcp_clock_hz"],
            &s["ws_tcp_clock_hz"],
            &s["tcp_clock_class"]
        ),
        (&json!(100), &json!(100), &json!("jiffies")),
        "{s}"
    );
    assert!(has(&me, "network.tcp_relay"), "{}", me["signals"]);
    let relay = signal(&me, "network.tcp_relay");
    assert!(
        relay["message"]
            .as_str()
            .unwrap()
            .contains("TCP timestamps tick at 100 Hz, as Linux kernels before 4.13 do"),
        "{relay}"
    );
    assert_eq!(relay["axis"], "anonymity");
    assert!(
        me["anonymity_flags"]
            .as_array()
            .unwrap()
            .contains(&json!("relay")),
        "{}",
        me["anonymity_flags"]
    );
    assert_documented(&me["signals"]);
    let line = logged_line(&visit, Version::HTTP_2, &body);
    assert!(line.contains(" clock=jiffies icmp=- "), "{line}");
    // v21 finds the same relay; a worker on another machine's platform or a
    // touch screen vetoes it there too.
    for (overlay, found) in [
        (json!({}), true),
        (json!({"worker_platform": "Linux x86_64"}), true),
        (json!({"worker_platform": "Linux armv8l"}), false),
        (json!({"touch": "5"}), false),
    ] {
        let observation = patch(probe_observation(&visit), overlay.clone());
        let risk = visit.observation(Version::HTTP_2, &observation).await;
        assert_eq!(
            has(&risk, "network.tcp_relay"),
            found,
            "{overlay} {}",
            risk["signals"]
        );
        assert_documented(&risk["signals"]);
    }
    // The same load through a current kernel: the automation verdict is the
    // same; the anonymity gains the relay's 10 (Tunnel) and site_risk follows.
    let state = AppState::for_tests();
    let current = clocked_page(
        &state,
        CHROME_LINUX,
        LINUX_CURRENT,
        240,
        Some(240),
        [240; 3],
    )
    .await;
    let control = current
        .me(Version::HTTP_2, &desktop_linux_client(&current))
        .await;
    assert_eq!(control["server"]["tcp_clock_class"], "ms");
    assert!(
        !has(&control, "network.tcp_relay"),
        "{}",
        control["signals"]
    );
    assert_eq!(
        (&me["score"], &me["action"]),
        (&control["score"], &control["action"])
    );
    let num = |v: &Value| v.as_u64().unwrap() as u32;
    assert_eq!(num(&me["anonymity"]), num(&control["anonymity"]).max(10));
    let want = bot_score::contextual_site_risk(num(&me["score"]), num(&me["anonymity"]));
    assert_eq!(me["site_risk"], serde_json::to_value(want).unwrap());
}

#[tokio::test]
async fn a_page_read_over_h3_proves_http3_for_its_own_token() {
    // The page over HTTP/3, its images and the report over pooled HTTP/2.
    let state = AppState::for_tests();
    let mut visit = Visit::start(&state, peer(71, 50_071), CHROME_LINUX).await;
    for missing in [true, false] {
        if !missing {
            let page = visit.h3(Method::GET, "/", b"").await;
            visit.token = page_token(std::str::from_utf8(&page.body).unwrap());
        }
        for tile in visit.browser_tiles() {
            let path = format!("/h/{}/{tile}.bmp", visit.token);
            let (status, _, _) = visit.tcp(Method::GET, &path, Vec::new()).await;
            assert_eq!(status, StatusCode::OK);
        }
        let me = visit.me(Version::HTTP_2, &probe_client(&visit)).await;
        assert_eq!(has(&me, "protocol.http3"), missing, "{}", me["signals"]);
        let risk = visit
            .observation(Version::HTTP_2, &probe_observation(&visit))
            .await;
        assert_eq!(has(&risk, "protocol.http3"), missing, "{}", risk["signals"]);
    }
}

#[tokio::test]
async fn a_worker_on_another_platform_is_the_same_finding_in_both_scorers() {
    // A rendered page whose navigator.platform a script replaced: the filter
    // on its path (extra IP headers on the SYN) no longer explains it all.
    // Another processor of the same OS is as much an override as another OS.
    for (i, worker) in ["Win32", "Linux aarch64"].into_iter().enumerate() {
        let state = AppState::for_tests();
        let peer = peer6(72, 50_072 + i as u16);
        let linux = Stack::Linux {
            window: 64_800,
            mss: 1440,
        };
        replay_handshake_ip(&state, peer, linux, 30_000, IpExtra::V6DestOpts);
        let visit = Visit::start(&state, peer, CHROME_LINUX).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let client = patch(
            rendered_client(&visit),
            json!({"contexts": {"worker": {"platform": worker}}}),
        );
        let me = visit.me(Version::HTTP_2, &client).await;
        let observation = patch(
            probe_observation(&visit),
            json!({"worker_platform": worker}),
        );
        let risk = visit.observation(Version::HTTP_2, &observation).await;
        for v in [&me, &risk] {
            let mut found = findings(&v["signals"]);
            found.sort();
            assert_eq!(
                found,
                ["consistency.navigator_override", "network.stack_anomaly"],
                "{worker}: {}",
                v["signals"]
            );
            assert_documented(&v["signals"]);
        }
        assert_eq!(me["score"], risk["bot_score"], "{worker}");
    }
}

#[tokio::test]
async fn a_page_without_a_pointer_is_no_path_filter_in_v21() {
    // The decoys show the CSS engine of a machine without a pointing device
    // under a desktop User-Agent: both score it beside the SYN's 40.
    let state = AppState::for_tests();
    let peer = peer6(73, 50_073);
    let linux = Stack::Linux {
        window: 64_800,
        mss: 1440,
    };
    replay_handshake_ip(&state, peer, linux, 30_000, IpExtra::V6DestOpts);
    let visit = Visit::start(&state, peer, CHROME_LINUX).await;
    let tiles = visit.tiles(|r| {
        matches!(
            r,
            Role::Eager | Role::LazyInView | Role::Css(Media::NoPointer)
        )
    });
    visit.tiles_over_h3(&tiles).await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    for v in [&me, &risk] {
        assert!(has(v, "consistency.input_device"), "{}", v["signals"]);
        assert!(has(v, "network.stack_anomaly"), "{}", v["signals"]);
        assert!(!has(v, "network.interception"), "{}", v["signals"]);
    }
    assert_eq!((&me["score"], &risk["bot_score"]), (&json!(52), &json!(52)));
    // A second pointer beacon, which no browser fetches, never lowers it.
    visit
        .tiles_over_h3(&visit.tiles(|r| matches!(r, Role::Css(Media::Fine))))
        .await;
    let me = visit.me(Version::HTTP_2, &rendered_client(&visit)).await;
    let risk = visit
        .observation(Version::HTTP_2, &probe_observation(&visit))
        .await;
    assert_eq!((&me["score"], &risk["bot_score"]), (&json!(60), &json!(60)));
}

#[tokio::test]
async fn a_worker_against_the_page_or_the_user_agent_is_no_relay_in_either_scorer() {
    // A SYN of another OS than the User-Agent's on a rendered page is a relay,
    // unless the worker says the page lied: about its processor, or about its
    // OS while the page's own platform is left out.
    let windows = Stack::Windows {
        window: 64_240,
        mss: 1460,
    };
    let linux = Stack::Linux {
        window: 64_240,
        mss: 1460,
    };
    for (i, (ua, stack, page, worker, points, relay)) in [
        (
            CHROME_LINUX,
            windows,
            "Linux x86_64",
            "Linux x86_64",
            1,
            true,
        ),
        (
            CHROME_LINUX,
            windows,
            "Linux x86_64",
            "Linux aarch64",
            90,
            false,
        ),
        (CHROME_WINDOWS, linux, "", "Linux x86_64", 70, false),
    ]
    .into_iter()
    .enumerate()
    {
        let state = AppState::for_tests();
        let peer = peer(74, 50_074 + i as u16);
        replay_handshake(&state, peer, stack, 30_000);
        let visit = Visit::start(&state, peer, ua).await;
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let mut client = patch(
            rendered_client(&visit),
            json!({"contexts": {"worker": {"platform": worker}}}),
        );
        client["contexts"]["main"]["platform"] = json!(page);
        client["js"]["platform"] = json!(page);
        let me = visit.me(Version::HTTP_2, &client).await;
        let observation = patch(
            probe_observation(&visit),
            json!({"platform": page, "worker_platform": worker}),
        );
        let risk = visit.observation(Version::HTTP_2, &observation).await;
        for v in [&me, &risk] {
            assert_eq!(has(v, "network.tcp_relay"), relay, "{i}: {}", v["signals"]);
        }
        let scores = (me["score"].as_u64(), risk["bot_score"].as_u64());
        let v21 = if relay { 0 } else { points };
        assert_eq!(scores, (Some(points), Some(v21)), "{i}: {}", me["signals"]);
    }
}

#[tokio::test]
async fn the_first_paint_never_names_a_clock_relay() {
    let state = AppState::for_tests();
    let visit = clocked_page(&state, CHROME_LINUX, LINUX_CURRENT, 240, Some(24), [24; 3]).await;
    // The homepage rendered over the connection's own 100 Hz SYN.
    assert!(!visit.html.contains("Relay between the browser"));
    assert!(!visit.html.contains("network.tcp_relay"));
    let (status, _, bytes) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    let get: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        get["server"]["tcp_clock_class"], "jiffies",
        "{}",
        get["server"]
    );
    assert!(!has(&get, "network.tcp_relay"), "{}", get["signals"]);
    let me = visit
        .me(Version::HTTP_2, &desktop_linux_client(&visit))
        .await;
    assert!(has(&me, "network.tcp_relay"), "{}", me["signals"]);
}

#[tokio::test]
async fn the_clock_relay_over_h3_uses_the_page_loads_websocket_syns() {
    // No SYN of its own: the page load's three /ws SYNs, 18 ticks over 180 ms.
    let state = AppState::for_tests();
    let visit = clocked_page(&state, CHROME_LINUX, LINUX_CURRENT, 180, None, [18; 3]).await;
    let body = desktop_linux_client(&visit);
    let me = visit.me(Version::HTTP_3, &body).await;
    assert_eq!(me["protocol"], "h3");
    assert!(has(&me, "network.tcp_relay"), "{}", me["signals"]);
    assert_eq!(me["server"]["ws_tcp_clock_hz"], 100, "{}", me["server"]);
    assert_documented(&me["signals"]);
    // One of the three through a current kernel (180 ticks over 180 ms).
    let state = AppState::for_tests();
    let visit = clocked_page(
        &state,
        CHROME_LINUX,
        LINUX_CURRENT,
        180,
        None,
        [18, 18, 180],
    )
    .await;
    let body = desktop_linux_client(&visit);
    let me = visit.me(Version::HTTP_3, &body).await;
    assert!(!has(&me, "network.tcp_relay"), "{}", me["signals"]);
    let s = &me["server"];
    assert_eq!(
        (&s["ws_tcp_clock_hz"], &s["tcp_clock_class"]),
        (&Value::Null, &json!("mixed")),
        "{s}"
    );
    let line = logged_line(&visit, Version::HTTP_3, &body);
    assert!(line.contains(" clock=mixed "), "{line}");
}

#[tokio::test]
async fn a_selective_middlebox_vetoes_the_clock_relay() {
    // The page's own connection and two /ws ones through an old kernel, the
    // third /ws connection around it.
    let state = AppState::for_tests();
    let visit = clocked_page(
        &state,
        CHROME_LINUX,
        LINUX_CURRENT,
        240,
        Some(24),
        [24, 24, 240],
    )
    .await;
    let body = desktop_linux_client(&visit);
    let me = visit.me(Version::HTTP_2, &body).await;
    assert!(!has(&me, "network.tcp_relay"), "{}", me["signals"]);
    assert_eq!(me["server"]["tcp_clock_class"], "mixed");
    let line = logged_line(&visit, Version::HTTP_2, &body);
    assert!(line.contains(" clock=mixed "), "{line}");
}

#[tokio::test]
async fn a_queued_own_handshake_alone_is_no_clock_relay() {
    // A 1 ms clock whose own ACK a queue held back: 20 ms away, 20 ticks
    // over a 55 ms handshake (364 Hz), beside three /ws handshakes of 20 ms;
    // 50 ms away, 50 ticks over 145 ms (345 Hz), beside /ws readings of
    // 1000, 1000 and one under 50 ms. No /ws reading agrees on a class, so
    // the own one is logged and decides nothing.
    for ws in [[(20, 20); 3], [(60, 60), (60, 60), (45, 45)]] {
        let own = if ws[0].0 == 20 { (55, 20) } else { (145, 50) };
        let state = AppState::for_tests();
        let visit = clocked_page_over(&state, CHROME_LINUX, LINUX_CURRENT, Some(own), ws).await;
        let body = desktop_linux_client(&visit);
        let me = visit.me(Version::HTTP_2, &body).await;
        let s = &me["server"];
        assert_eq!(
            (&s["ws_tcp_clock_hz"], &s["tcp_clock_class"]),
            (&Value::Null, &json!("jiffies")),
            "{own:?} {s}"
        );
        assert!(!has(&me, "network.tcp_relay"), "{own:?} {}", me["signals"]);
        let line = logged_line(&visit, Version::HTTP_2, &body);
        assert!(line.contains(" clock=jiffies "), "{line}");
    }
}

#[tokio::test]
async fn the_h3_stand_in_clock_still_feeds_the_implausible_clock_rule() {
    // /ws SYNs reading 24 Hz over 1 s handshakes: the h3 /me takes the first
    // one's rate, and the automation rule judges it.
    let state = AppState::for_tests();
    let visit = clocked_page(&state, CHROME_LINUX, LINUX_CURRENT, 1000, None, [24; 3]).await;
    let me = visit
        .me(Version::HTTP_3, &desktop_linux_client(&visit))
        .await;
    let s = &me["server"];
    assert_eq!(
        (
            &s["tcp_clock_hz"],
            &s["ws_tcp_clock_hz"],
            &s["tcp_clock_class"]
        ),
        (&json!(24), &json!(24), &json!("other")),
        "{s}"
    );
    assert_eq!(
        signal(&me, "network.tcp_clock")["message"],
        "TCP timestamp clock frequency implausible for a real OS (crafted/emulated stack)"
    );
    assert!(!has(&me, "network.tcp_relay"), "{}", me["signals"]);
}

#[tokio::test]
async fn an_android_tablet_in_desktop_mode_is_not_a_relay() {
    // Chrome's desktop site on an Android tablet: the X11 UA and a "Linux"
    // platform hint over a 4.x kernel's 100 Hz clock, but the page reports
    // an ARM platform with touch points.
    let state = AppState::for_tests();
    let visit = clocked_page(&state, CHROME_LINUX, LINUX_CLASSIC, 240, Some(24), [24; 3]).await;
    let body = patch(
        probe_client(&visit),
        json!({"js": {"platform": "Linux armv8l", "max_touch_points": 5}, "uach": "arm:64::"}),
    );
    let me = visit.me(Version::HTTP_2, &body).await;
    assert!(!has(&me, "network.tcp_relay"), "{}", me["signals"]);
    let line = logged_line(&visit, Version::HTTP_2, &body);
    assert!(line.contains(" clock=jiffies "), "{line}");
}

#[tokio::test]
async fn the_clock_is_logged_under_other_uas() {
    // Firefox on Linux, and a Windows Chrome UA over a Linux SYN (the OS
    // mismatch's path): the clock's class is logged, and decides nothing.
    for ua in [FIREFOX_LINUX, CHROME_WINDOWS] {
        let mut seen = Vec::new();
        for ticks in [24, 240] {
            let state = AppState::for_tests();
            let visit = clocked_page(&state, ua, LINUX_CURRENT, 240, Some(ticks), [ticks; 3]).await;
            let body = desktop_linux_client(&visit);
            let me = visit.me(Version::HTTP_2, &body).await;
            assert_documented(&me["signals"]);
            let line = logged_line(&visit, Version::HTTP_2, &body);
            let class = if ticks == 24 { "jiffies" } else { "ms" };
            assert!(line.contains(&format!(" clock={class} ")), "{ua}: {line}");
            seen.push((
                codes(&me["signals"]),
                me["score"].clone(),
                me["anonymity"].clone(),
            ));
        }
        assert_eq!(seen[0], seen[1], "{ua}");
    }
}

#[tokio::test]
async fn the_icmp_class_is_shown_and_logged_but_scores_nothing() {
    for version in [Version::HTTP_2, Version::HTTP_3] {
        let state = AppState::for_tests();
        let own = (version == Version::HTTP_2).then_some(0);
        let visit = clocked_page(&state, CHROME_WINDOWS, WINDOWS_CLASSIC, 180, own, [0; 3]).await;
        let body = probe_client(&visit);
        let off = visit.me(version, &body).await;
        let s = &off["server"];
        assert_eq!(
            (&s["icmp"], &s["icmp_rtt_ms"]),
            (&json!("-"), &Value::Null),
            "{s}"
        );
        // The echo came back from the address in 2 ms; the /ws handshakes
        // took 180.
        state
            .icmp
            .put_result(&visit.token, Ipv4Addr::LOCALHOST, 2_000);
        let on = visit.me(version, &body).await;
        let s = &on["server"];
        assert_eq!(
            (&s["icmp"], &s["icmp_rtt_ms"]),
            (&json!("leg_far"), &json!(2.0)),
            "{s}"
        );
        let line = logged_line(&visit, version, &body);
        assert!(line.contains(" icmp=leg_far ja4="), "{line}");
        assert!(!line.contains("180") && !line.contains("2.0"), "{line}");
        for key in ["signals", "score", "action", "anonymity", "site_risk"] {
            assert_eq!(on[key], off[key], "{key}");
        }
        assert_documented(&on["signals"]);
    }
}

#[tokio::test]
async fn a_ws_upgrade_probes_its_address_once() {
    const PUBLIC: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    let mut state = AppState::for_tests();
    state.icmp = std::sync::Arc::new(crate::icmp_probe::IcmpProbe::recording(90));
    let server = serve_loopback_as(&state, IpAddr::V4(PUBLIC)).await;
    let http = reqwest::Client::builder()
        .no_proxy()
        .user_agent(CHROME_WINDOWS)
        .build()
        .unwrap();
    let page = || async {
        let html = http
            .get(format!("http://{server}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        html.split("/h/")
            .nth(1)
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_owned()
    };
    let zero = std::time::Duration::ZERO;
    let first = page().await;
    let port = std::sync::Mutex::new(None);
    let on_connect = |c: SocketAddr| *port.lock().unwrap() = Some(c.port());
    assert!(
        ws_rtt_session_from(server, &first, zero, on_connect)
            .await
            .is_some()
    );
    let port = port.lock().unwrap().unwrap();
    assert_eq!(state.icmp.bursts(), [(PUBLIC, port)]);
    // The page's other two connections, a second page from the address
    // within 90 s, and an upgrade without a valid token: no burst.
    for _ in 0..2 {
        assert!(ws_rtt_session(server, &first, zero).await.is_some());
    }
    let second = page().await;
    assert!(ws_rtt_session(server, &second, zero).await.is_some());
    assert!(
        ws_rtt_session(server, &"0".repeat(32), zero)
            .await
            .is_none()
    );
    assert_eq!(state.icmp.bursts(), [(PUBLIC, port)]);
}

// ---------------------------------------------------------------------------
// TLS reply timing: logged, never scored
// ---------------------------------------------------------------------------

/// A frame as the sniffer captured it, with its capture time (µs).
type CapturedFrame = (Vec<u8>, u64);

/// The rest of a TLS handshake after [`replay_handshake`], as the sniffer
/// captures it: the ClientHello `gap_us` after the handshake ACK, the client's
/// ACKs of the server's three-segment flight one handshake RTT later, and its
/// TLS reply `hidden_us` after the last. Sequence numbers continue the
/// handshake's (ISN 1000, the server's 1999), and TSvals its clock (24 ticks
/// over the handshake RTT) when its SYN carried them. Returns the frames before
/// the reply and the reply, each with its capture time.
fn relay_frames(
    state: &AppState,
    client: SocketAddr,
    gap_us: u64,
    hidden_us: u64,
) -> (Vec<CapturedFrame>, CapturedFrame) {
    let rec = state.fp.lookup_exact(client.ip(), client.port()).unwrap();
    assert!(rec.rtt_us > 0, "replay the handshake first");
    let rtt = u64::from(rec.rtt_us);
    let frame = |at: u64, seq: u32, ack: u32, len: usize| {
        let eth = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        let ip = match client.ip() {
            IpAddr::V4(src) => eth.ipv4(src.octets(), SERVER_IP.octets(), 52),
            IpAddr::V6(src) => eth.ipv6(src.octets(), SERVER_IP6.octets(), 52),
        };
        let tsval = 3_000_000_000 + (at * 24 / rtt) as u32;
        let opts: &[TcpOptionElement] = if rec.sig.ts {
            &[
                TcpOptionElement::Noop,
                TcpOptionElement::Noop,
                TcpOptionElement::Timestamp(tsval, 1),
            ]
        } else {
            &[]
        };
        let tcp = ip
            .tcp(client.port(), 443, seq, 64_240)
            .ack(ack)
            .options(opts)
            .unwrap();
        let mut out = Vec::with_capacity(tcp.size(len));
        tcp.write(&mut out, &vec![0x16; len]).unwrap();
        (out, rec.syn_us + at)
    };
    let hello = rtt + gap_us;
    let flight = hello + rtt;
    let reply = flight + 100 + hidden_us;
    (
        vec![
            frame(hello, 1_001, 2_000, 517),
            frame(flight, 1_518, 4_896, 0),
            frame(flight + 100, 1_518, 6_000, 0),
        ],
        frame(reply, 1_518, 6_000, 80),
    )
}

/// [`relay_frames`], all of them through the sniffer.
fn replay_relay_exchange(state: &AppState, client: SocketAddr, gap_us: u64, hidden_us: u64) {
    let (before, reply) = relay_frames(state, client, gap_us, hidden_us);
    for (frame, at) in before.iter().chain([&reply]) {
        state.fp.ingest_ethernet(frame, *at);
    }
}

/// `GET /me` from curl after a handshake over `stack` and, when given, its
/// TLS exchange's (G, H) in µs: the verdict JSON.
async fn curl_me(port: u16, stack: Stack, exchange: Option<(u64, u64)>) -> Value {
    let state = AppState::for_tests();
    let client = peer(140, port);
    replay_handshake(&state, client, stack, 40_000);
    replay_hello(&state, client, &curl814_hello());
    if let Some((gap, hidden)) = exchange {
        replay_relay_exchange(&state, client, gap, hidden);
    }
    let mut visit = Visit::start(&state, client, CURL).await;
    visit.sec_fetch = SecFetch::Absent;
    visit.accept_language = None;
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

/// What a verdict decides, without the server-measured values shown beside
/// it.
fn decided(me: &Value) -> Value {
    json!([
        me["score"],
        me["action"],
        me["anonymity"],
        me["anonymity_flags"],
        me["signals"]
    ])
}

#[tokio::test]
async fn curl_through_a_connect_relay_shows_the_hidden_round_trip_and_scores_nothing() {
    for (port, stack, exchange, class) in [
        // (a) A CONNECT relay: the hello waits for the upstream connect,
        // the reply for the leg behind the relay.
        (52_001, LINUX_CURRENT, (300_000, 300_000), "relay_far"),
        // (b) Direct.
        (52_002, LINUX_CURRENT, (300, 3_000), "near"),
        // (c) A relay that confirms before it connects.
        (52_003, LINUX_CURRENT, (500, 300_000), "tls_only"),
        // (d) A Windows stack sends no TCP timestamps: raw values.
        (
            52_004,
            WINDOWS_CLASSIC,
            (300_000, 300_000),
            "nots_relay_far",
        ),
    ] {
        let me = curl_me(port, stack, Some(exchange)).await;
        let server = &me["server"];
        assert_eq!(server["tls_relay_own"], class, "{server}");
        assert_eq!(server["tls_relay_page"], "-");
        assert!(server["ws_hello_gap_ms"].is_null() && server["ws_tls_hidden_rtt_ms"].is_null());
        let gap = server["hello_gap_ms"].as_f64().unwrap();
        let hidden = server["tls_hidden_rtt_ms"].as_f64().unwrap();
        if class.ends_with("relay_far") {
            assert!(
                (gap - 300.0).abs() < 1.0 && (hidden - 300.0).abs() < 1.0,
                "{server}"
            );
        }
        // The same request without the exchange decides the same.
        let plain = curl_me(port + 100, stack, None).await;
        assert_eq!(plain["server"]["tls_relay_own"], "-");
        assert_eq!(decided(&me), decided(&plain), "{class}");
    }
}

#[tokio::test]
async fn a_relayed_page_load_logs_both_classes_on_both_transports() {
    let load = |exchange: Option<(u64, u64)>| {
        visit_with_websockets(
            AppState::for_tests(),
            CHROME_WINDOWS,
            move |state, _, client| {
                replay_handshake(state, client, LINUX_CURRENT, 30_000);
                replay_hello(state, client, &chrome155_hello());
                if let Some((gap, hidden)) = exchange {
                    replay_relay_exchange(state, client, gap, hidden);
                }
            },
        )
    };
    let mut results = Vec::new();
    for exchange in [None, Some((300_000, 300_000))] {
        let visit = load(exchange).await;
        // (e) The page's own connection over HTTP/2.
        replay_handshake(&visit.state, visit.peer, LINUX_CURRENT, 30_000);
        replay_hello(&visit.state, visit.peer, &chrome155_hello());
        if let Some((gap, hidden)) = exchange {
            replay_relay_exchange(&visit.state, visit.peer, gap, hidden);
        }
        visit.tiles_over_h3(&visit.browser_tiles()).await;
        let body = rendered_client(&visit);
        let me = visit.me(Version::HTTP_2, &body).await;
        let line = crate::web_service::LOGGED_ME_VERDICT.take().unwrap();
        // (f) The same page asking over HTTP/3: its own transport is QUIC.
        let h3 = visit.me(Version::HTTP_3, &body).await;
        results.push((me, line, h3));
    }
    let (plain, plain_line, plain_h3) = &results[0];
    assert!(
        plain_line.contains(" ja4=exact tls_relay=-/- tls_issues="),
        "{plain_line}"
    );
    assert_eq!(plain_h3["server"]["tls_relay_page"], "-");
    let (me, line, h3) = &results[1];
    assert!(
        line.contains(" ja4=exact tls_relay=relay_far/relay_far tls_issues="),
        "{line}"
    );
    assert!(!line.contains("300"), "{line}");
    assert_eq!(me["server"]["tls_relay_own"], "relay_far");
    assert_eq!(
        me["server"]["ws_tls_hidden_rtt_ms"], 300.0,
        "{}",
        me["server"]
    );
    assert_eq!(decided(me), decided(plain));
    let server = &h3["server"];
    assert_eq!(
        (&server["tls_relay_own"], &server["tls_relay_page"]),
        (&json!("-"), &json!("relay_far"))
    );
    assert!(server["hello_gap_ms"].is_null() && server["tls_hidden_rtt_ms"].is_null());
    assert_eq!(server["ws_hello_gap_ms"], 300.0, "{server}");
    assert_eq!(decided(h3), decided(plain_h3));
    assert_documented(&me["signals"]);
}

#[tokio::test]
async fn a_tls_reply_the_sniffer_reads_after_the_request_started_is_waited_for() {
    // (g) The reply shares a segment with the request: the handler runs
    // first, and the sniffer reads it 4 ms later.
    let state = AppState::for_tests();
    let client = peer(141, 52_020);
    replay_handshake(&state, client, LINUX_CURRENT, 40_000);
    replay_hello(&state, client, &curl814_hello());
    let visit = Visit::start(&state, client, CURL).await;
    let (before, (reply, at)) = relay_frames(&state, client, 300_000, 300_000);
    for (frame, at) in &before {
        state.fp.ingest_ethernet(frame, *at);
    }
    assert!(state.fp.relay_pending(client.ip(), client.port()));
    let fp = state.fp.clone();
    let late = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(4)).await;
        fp.ingest_ethernet(&reply, at);
    });
    let (status, _, body) = visit.tcp(Method::GET, "/me", Vec::new()).await;
    late.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let me: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        me["server"]["tls_relay_own"], "relay_far",
        "{}",
        me["server"]
    );
}

#[tokio::test]
async fn settle_relay_waits_only_for_an_open_clock_and_at_most_ten_ms() {
    use crate::web_service::settle_relay;
    let state = AppState::for_tests();
    let client = peer(142, 52_030);
    // No clock at all.
    assert_eq!(settle_relay(&state.fp, client, Version::HTTP_2).await, 0);
    replay_handshake(&state, client, LINUX_CURRENT, 40_000);
    let (before, (reply, at)) = relay_frames(&state, client, 300, 3_000);
    for (frame, at) in &before {
        state.fp.ingest_ethernet(frame, *at);
    }
    // Open: HTTP/3 never waits (its port is a UDP one); TCP gives up after
    // five 2 ms steps and the clock reads `pend`.
    assert_eq!(settle_relay(&state.fp, client, Version::HTTP_3).await, 0);
    let started = std::time::Instant::now();
    assert_eq!(settle_relay(&state.fp, client, Version::HTTP_2).await, 5);
    assert!(started.elapsed() >= std::time::Duration::from_millis(10));
    assert_eq!(
        crate::geo_rtt::relay_class(
            state
                .fp
                .lookup_relay_exact(client.ip(), client.port())
                .as_ref()
        ),
        "pend"
    );
    // Frozen from another task while it waits.
    let fp = state.fp.clone();
    let late = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        fp.ingest_ethernet(&reply, at);
    });
    let waited = settle_relay(&state.fp, client, Version::HTTP_2).await;
    late.await.unwrap();
    assert!((1..5).contains(&waited), "{waited}");
    assert!(!state.fp.relay_pending(client.ip(), client.port()));
    // Frozen: no wait.
    assert_eq!(settle_relay(&state.fp, client, Version::HTTP_2).await, 0);
}
