//! Network-stack fingerprints of the browser families: the TLS ClientHello
//! (JA4) and the HTTP/2 connection preface (SETTINGS, WINDOW_UPDATE and the
//! order of the pseudo-headers in the first HEADERS frame). A User-Agent can
//! say anything; the network stack is the engine's. curl-impersonate and
//! tls-client copy Chrome's ClientHello but rarely its HTTP/2, and Python, Go
//! and Node clients match neither.
//!
//! References are captured (`tests/fixtures/`, see its README). Chromium's come
//! from Chrome 155: cipher suites within its set ([`CHROMIUM_SUITES`]) with h2
//! offered first, SETTINGS `1:65536;2:0;4:6291456;6:262144`, WINDOW_UPDATE
//! 15663105, pseudo-headers `:method :authority :scheme :path`. WebKit's come
//! from Safari on macOS 12.3.1-26.4 and iOS 18.4-26.4 (testssl.sh's Wireshark
//! captures) and iOS 27.0: cipher hash `a09f3c656075` (20 suites, 3DES among
//! them), judged under a strict Safari UA in that range only
//! ([`safari_judged`]), never by its ALPN: Safari's WebSocket hello offers
//! `http/1.1` alone, and so does every hello to a host it stopped speaking h2
//! with. For Firefox and WebKit only the HTTP/2 pseudo-header order is checked
//! (Firefox `m,p,a,s`; WebKit `m,s,p,a` or `m,s,a,p`), the stable part of their
//! HTTP/2 fingerprint. Firefox's ClientHello is judged by its TLS library's
//! marks, never its JA4: Firefox 158 sends Chromium's exact cipher suites, and
//! prefs, policies, ESR and Tor change them. NSS always sends record_size_limit
//! and never ALPS ([`ja4_mismatch`]); WebKit's marks are not judged. Under a
//! Firefox or Apple WebKit UA, a hello that offers RC4, NULL, export, anonymous
//! or single-DES suites is another stack too ([`legacy_suites`]). An HTTP/3
//! request's own hello is a QUIC one; its page load's `/ws` TCP hello stands in
//! (under a Safari UA only where it was captured, iOS 18 and later:
//! [`safari_h3_judged`]), judged without its ALPN or ALPS (Chromium's and
//! Safari's WebSocket connections offer only http/1.1). Under a Chromium UA the
//! QUIC hello itself is judged by its transport parameters ([`quic_mismatch`]),
//! by whether its extensions come sorted, a template's order: Chromium shuffles
//! them ([`quic_hello_mismatch`]), and by whether it carries ALPS, which quiche
//! always asks for ([`quic_alps_mismatch`]). Under an iOS Safari 18+ UA it must
//! carry GREASE, as Apple's QUIC stack always does ([`webkit_quic_mismatch`]).
//!
//! A TLS-inspecting proxy or antivirus replaces both with its own; `merge`
//! reads a mismatch under an otherwise consistent rendering browser as that
//! interception (anonymity), not as automation, and v21 reads the TCP
//! ClientHello's parts the same way (`bot_score::tcp_stack_parts`).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Browser engine families by their network stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    Chromium,
    Firefox,
    /// Safari, and every iOS browser (they all use WebKit's network stack).
    /// Its HTTP/2 pseudo-header order was never captured (curl_cffi's Safari
    /// model agrees: `m,s,a,p`), and `h2_mismatch` applies it to every iPhone
    /// UA: CriOS, FxiOS, EdgiOS and any future BrowserEngineKit engine too.
    WebKit,
}

impl Family {
    fn name(self) -> &'static str {
        match self {
            Family::Chromium => "Chromium",
            Family::Firefox => "Firefox",
            Family::WebKit => "WebKit",
        }
    }
}

pub(crate) fn ua_family(ua: &str) -> Option<Family> {
    if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        Some(Family::WebKit)
    } else if ua.contains("Firefox/") {
        Some(Family::Firefox)
    } else if ua.contains("Chrome/") || ua.contains("Chromium/") {
        Some(Family::Chromium)
    } else if ua.contains("Safari/") && ua.contains("Version/") {
        Some(Family::WebKit)
    } else {
        None
    }
}

/// The cipher suites Chromium offers: Chrome 155's 15, and 3DES (`0x000a`),
/// which builds before Chrome 93 still sent. A set, not the JA4 cipher hash:
/// `--cipher-suite-blacklist` (full Chrome; the headless shell ignores it)
/// takes suites out, so only a suite outside the set says "another stack".
/// Firefox 158 sends the same 15 and its TLS 1.2 cap or a hardened profile a
/// subset, so a hello within the set proves nothing (not even "not NSS"):
/// NSS under a Chromium UA is caught by `tls_penalty`'s no-GREASE rule.
/// rustls's nine suites are within the set too, but its default hello also
/// offers the renegotiation SCSV `0x00ff`, which is not; only a TLS 1.3-only
/// rustls is left to the no-GREASE rule.
const CHROMIUM_SUITES: [u16; 16] = [
    0x000a, 0x002f, 0x0035, 0x009c, 0x009d, 0x1301, 0x1302, 0x1303, 0xc013, 0xc014, 0xc02b, 0xc02c,
    0xc02f, 0xc030, 0xcca8, 0xcca9,
];

/// A hello's cipher suites (GREASE left out, as `ClientHello::ciphers` has
/// them) include one outside [`CHROMIUM_SUITES`]. Kept as this one bit, not
/// the list: a hello may carry 32,000 suites.
pub(crate) fn non_chromium_suites(suites: impl IntoIterator<Item = u16>) -> bool {
    suites
        .into_iter()
        .any(|suite| !CHROMIUM_SUITES.contains(&suite))
}

/// WebKit's JA4 cipher hash: the 20 suites (3DES `0x000a`/`0xc008`/`0xc012`
/// among them) of every captured Safari, 15.4 on macOS 12.3.1 to 27.0 on iOS,
/// on its page connections and its WebSocket ones alike.
const WEBKIT_CIPHER_HASHES: [&str; 1] = ["a09f3c656075"];

/// The JA4's cipher hash (its second `_` part) is WebKit's.
pub(crate) fn webkit_cipher_hash(ja4: &str) -> bool {
    ja4.split('_')
        .nth(1)
        .is_some_and(|ciphers| WEBKIT_CIPHER_HASHES.contains(&ciphers))
}

/// The newest Safari major with a captured hello: iOS Safari 27.0, whose page
/// hello is 26.4's JA4 (macOS 27 is taken to match it, as macOS and iOS 26.4
/// do). Later ones are reported in `me_verdict`, not judged, until a capture
/// shows their suites.
const SAFARI_NEWEST_CAPTURED: u32 = 27;

/// Safari's version, from a UA of Safari's own shape only: an Apple platform
/// token, then `(KHTML, like Gecko) Version/<v> [Mobile/<x> ]Safari/<build>`
/// with `Safari/` the last token. The OS token is frozen (macOS says 10_15_7,
/// iOS 26 says 18_6), so only `Version/` is read. The shape leaves out CriOS,
/// FxiOS and GSA (no `Version/`), EdgiOS (its token follows `Version/`),
/// in-app and DuckDuckGo suffixes, Applebot, WebKitGTK/WPE/Playwright-WebKit
/// (X11) and Android WebView.
pub(crate) fn safari_version(ua: &str) -> Option<(u32, u32)> {
    if !["(Macintosh;", "(iPhone;", "(iPad;", "(iPod"]
        .iter()
        .any(|platform| ua.contains(platform))
    {
        return None;
    }
    let (version, rest) = ua
        .split_once("(KHTML, like Gecko) Version/")?
        .1
        .split_once(' ')?;
    let rest = match rest.strip_prefix("Mobile/") {
        Some(mobile) => mobile.split_once(' ')?.1,
        None => rest,
    };
    let build = rest.strip_prefix("Safari/")?;
    if build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let mut numbers = version.split('.');
    let major = numbers.next()?.parse().ok()?;
    let minor = numbers.next().map_or(Some(0), |m| m.parse().ok())?;
    Some((major, minor))
}

/// A Safari UA whose TLS stack was captured: iOS/iPadOS from 15.4, macOS from
/// Safari 17.0 (the stack is the OS's, and Safari 15.4-16 also ran on Catalina
/// and Big Sur, whose hellos are not captured), up to
/// [`SAFARI_NEWEST_CAPTURED`]. Anything else is not judged (fail-open).
pub(crate) fn safari_judged(ua: &str) -> bool {
    let Some(version) = safari_version(ua) else {
        return false;
    };
    let floor = if ua.contains("(Macintosh;") {
        (17, 0)
    } else {
        (15, 4)
    };
    version >= floor && version.0 <= SAFARI_NEWEST_CAPTURED
}

/// A TCP ClientHello (`t…` JA4) that the UA's TLS stack never sends: a suite
/// outside [`CHROMIUM_SUITES`] (the caller's `non_chromium_suites` bit; a
/// missing suite is not judged), or on the connection's own hello no h2
/// offered first, under a Chromium UA; another JA4 cipher hash than WebKit's
/// under a judged Safari UA. Under a current Firefox UA ([`gecko_current`])
/// the hello's library marks are judged instead (`marks`, an exact hello;
/// `None` judges nothing). Points and reason.
///
/// `own_connection` is false for an HTTP/3 page load's `/ws` hello, which
/// Chromium and Safari send with ALPN `http/1.1` alone and no ALPS: only its
/// cipher suites are judged there. NSS's marks do not depend on the ALPN
/// (Firefox's `/ws` hello carries record_size_limit), so they are judged on
/// both. A rule on ALPS's absence must require `own_connection`.
///
/// The ALPN is a client's choice per connection, judged on Chromium's own hello
/// only: Chrome offers `http/1.1` alone on its WebSockets (which carry no
/// verdict here) and to a host that answered HTTP_1_1_REQUIRED (this server
/// never does), so a fetch on such a hello is a script's. Safari offers it
/// alone on its WebSockets and on every connection to a host it stopped
/// speaking h2 with, so WebKit is judged by its cipher hash alone (Firefox's
/// marks never read the ALPN either).
pub(crate) fn ja4_mismatch(
    ua: &str,
    ja4: &str,
    non_chromium_suites: bool,
    marks: Option<u8>,
    own_connection: bool,
) -> Option<(u32, String)> {
    if !ja4.starts_with('t') {
        return None;
    }
    let mut parts = ja4.split('_');
    let head = parts.next()?;
    let ciphers = parts.next()?;
    let (family, ciphers_match) = if safari_judged(ua) {
        (Family::WebKit, WEBKIT_CIPHER_HASHES.contains(&ciphers))
    } else {
        match ua_family(ua)? {
            Family::Chromium => (Family::Chromium, !non_chromium_suites),
            Family::Firefox if gecko_current(ua) => return firefox_marks_mismatch(ja4, marks?),
            _ => return None,
        }
    };
    if !own_connection {
        return (!ciphers_match).then(|| {
            (
                30,
                format!(
                    "TLS ClientHello on this page's WebSocket connections is not {}'s (JA4 {ja4}): cipher set of another TLS stack",
                    family.name()
                ),
            )
        });
    }
    if family == Family::WebKit {
        return (!ciphers_match).then(|| {
            (
                30,
                format!(
                    "TLS ClientHello is not WebKit's (JA4 {ja4}): cipher set of another TLS stack"
                ),
            )
        });
    }
    (head.get(8..10)? != "h2" || !ciphers_match).then(|| {
        (
            30,
            format!(
                "TLS ClientHello is not {}'s (JA4 {ja4}): cipher set or ALPN of another TLS stack",
                family.name()
            ),
        )
    })
}

/// NSS's client marks, held by every captured Firefox 115-158 (ESR, release,
/// resistFingerprinting, PSK resumption, a TLS 1.2 cap, h2 off), Tor Browser
/// 15 and SeaMonkey 2.53.24: record_size_limit is sent unconditionally (no
/// pref; 0x4000 when capped at TLS 1.2) and ALPS never. ALPS is Chromium's
/// (impersonators copy it); OpenSSL, Node, Go and rustls send no
/// record_size_limit. GnuTLS (wget) and curl_cffi's Firefox targets carry
/// both marks right and pass.
fn firefox_marks_mismatch(ja4: &str, marks: u8) -> Option<(u32, String)> {
    let reason = if crate::tls_fp::has_alps(marks) {
        "it carries ALPS, which Chromium's TLS stack sends and Firefox never does"
    } else if marks & crate::tls_fp::MARK_RECORD_SIZE_LIMIT == 0 {
        "no record_size_limit extension, which Firefox's TLS library (NSS) always sends"
    } else {
        return None;
    };
    Some((
        30,
        format!("TLS ClientHello is not Firefox's (JA4 {ja4}): {reason}"),
    ))
}

/// A Firefox UA whose TLS stack is current NSS: Firefox/115 or later (the
/// oldest ESR captured) with Gecko's `Gecko/` token. Pale Moon and Basilisk
/// (Goanna on UXP's own NSS build, never captured) and Servo (rustls, no
/// record_size_limit) also say `Firefox/`; they are not judged. Firefox on
/// iOS is WebKit and never gets here.
fn gecko_current(ua: &str) -> bool {
    ua.contains("Gecko/")
        && !gecko_fork(ua)
        && crate::web_service::ua_major(ua, "Firefox/").is_some_and(|major| major >= 115)
}

/// A `Firefox/` UA whose TLS library is not Mozilla's current NSS.
pub(crate) fn gecko_fork(ua: &str) -> bool {
    ["Goanna/", "PaleMoon/", "Basilisk/", "Servo/"]
        .iter()
        .any(|fork| ua.contains(fork))
}

/// A TCP ClientHello (`t…` JA4) offering cipher suites of a class no current
/// browser sends (`legacy`, `tls_fp::LEGACY_*` bits), under a Firefox 100+ UA
/// (`expected_h3`, not a UXP or Servo fork) or an Apple WebKit 16+ UA: an old
/// TLS library, or an interception box that offers its own. Among testssl.sh's
/// simulated clients the last browsers offering any are Firefox 35, Safari 9
/// and Chrome 42 (RC4). Chromium UAs are left to `ja4_mismatch`, which any
/// extra suite already trips (those without `expected_h3`, such as Cubot
/// WebViews, stay unjudged); other WebKit ports (WebKitGTK, WPE, PS5,
/// Android's stock browser) and a major that does not parse are not judged.
/// Points and reason.
pub(crate) fn legacy_suites(
    ua: &str,
    ja4: &str,
    legacy: u8,
    expected_h3: bool,
) -> Option<(u32, String)> {
    if legacy == 0 || !ja4.starts_with('t') {
        return None;
    }
    let major = crate::web_service::ua_major;
    let current = match ua_family(ua)? {
        Family::Firefox => expected_h3 && !gecko_fork(ua) && major(ua, "Firefox/")? >= 100,
        // The iOS version, never macOS's frozen "Mac OS X 10_15_7".
        Family::WebKit if ["iPhone", "iPad", "iPod"].iter().any(|d| ua.contains(d)) => {
            let os = ua.split_once(" OS ")?.1;
            let digits = os.find(|c: char| !c.is_ascii_digit())?;
            os[digits..].starts_with('_') && os[..digits].parse::<u32>().ok()? >= 16
        }
        Family::WebKit if ua.contains("Macintosh") => major(ua, "Version/")? >= 16,
        Family::WebKit | Family::Chromium => false,
    };
    current.then(|| {
        (
            25,
            format!(
                "TLS ClientHello offers cipher suites no current browser sends ({}): an old TLS library or interception box",
                crate::tls_fp::legacy_names(legacy).join(", ")
            ),
        )
    })
}

/// QUIC transport parameters that Chromium's stack (quiche) never sends,
/// under a Chromium UA. quiche adds a GREASE parameter and a reserved version
/// in `version_information` to every connection; every Linux build measured,
/// 113 to 155, carries both. curl over OpenSSL 3.5's QUIC, quinn and quic-go
/// lack the version list, curl the GREASE parameter too. Only presence is
/// judged: the GREASE id, the versions and the parameter order change per
/// connection or per build; a malformed list is unknown, and with no
/// parameters read nothing is judged. Nor does Chrome connect on a pre-RFC
/// draft version: its drafts spoke ALPN `h3-29`, which the listener does not
/// offer (and quinn does not complete v2). Android WebView is exempt (an app
/// may answer from its own stack). `version` is the connection's. Points and
/// reason.
pub(crate) fn quic_mismatch(
    ua: &str,
    version: u32,
    tps: Option<&crate::quic_fp::QuicTps>,
) -> Option<(u32, String)> {
    if !quic_judged(ua) {
        return None;
    }
    let tps = tps?;
    let mut missing = Vec::new();
    if crate::quic_fp::is_draft(version) {
        missing.push(format!("draft version {version:08x}"));
    }
    if !tps.grease {
        missing.push("no GREASE parameter".to_owned());
    }
    if tps.reserved_version == Some(false) {
        missing.push("no version list with a reserved version".to_owned());
    }
    (!missing.is_empty()).then(|| {
        (
            30,
            format!(
                "QUIC transport parameters are not Chromium's ({})",
                missing.join("; ")
            ),
        )
    })
}

/// A Chromium UA whose QUIC stack is judged: Chrome 113 (the oldest build
/// measured) or later, not Android WebView.
fn quic_judged(ua: &str) -> bool {
    ua_family(ua) == Some(Family::Chromium)
        && !ua.contains("; wv)")
        && crate::web_service::ua_major(ua, "Chrome/").is_some_and(|m| m >= 113)
}

/// A QUIC ClientHello whose extensions come in ascending codepoint order
/// (`tls_fp::ClientHello::extensions_ascending`), under a judged Chromium UA
/// (the gate is [`quic_mismatch`]'s). Chromium shuffles them on every
/// connection: no captured Chrome 113-155 QUIC hello is ascending, while
/// curl_cffi 0.16.3's chrome146, chrome150 and `chrome` targets send them
/// sorted. No captured TLS or QUIC library sorts them, BoringSSL's unpermuted
/// order is not ascending, and NSS shuffles neqo's hello but always ends it
/// with 0x0039 and 0xfe0d. 45 is a calibration choice, not proof that nothing
/// innocent sorts: one more automation finding of 6 or more reaches challenge.
/// Points and reason.
pub(crate) fn quic_hello_mismatch(ua: &str, extensions_ascending: bool) -> Option<(u32, String)> {
    (extensions_ascending && quic_judged(ua)).then(|| {
        (
            45,
            "QUIC ClientHello is not Chromium's: its extensions are in ascending codepoint order, a fixed template (Chromium shuffles them on every connection)".into(),
        )
    })
}

/// A QUIC ClientHello offering h3 without ALPS (either codepoint), under a
/// judged Chromium UA (the gate is [`quic_mismatch`]'s). quiche's
/// `TlsClientHandshaker::SetAlpn` asks BoringSSL for ALPS on every IETF QUIC
/// connection, unconditionally at the quiche revisions Chrome 113, 120, 131,
/// 142 and 155 pin, and BoringSSL sends it whenever ALPN is offered over TLS
/// 1.3, in an ECH outer hello too. Chromium's only switch picks the codepoint
/// (`UseNewAlpsCodepointQUIC`, the QUIC trial's `use_new_alps_codepoint`);
/// the trial's `set_quic_flags` reaches no flag that gates it. Every Chrome
/// 113-155 QUIC hello captured carries it (`0x4469` to 131, `0x44cd` from
/// 142); quinn, quic-go, curl over OpenSSL and Firefox's neqo send none.
/// Points and reason.
pub(crate) fn quic_alps_mismatch(ua: &str, alpn: &[String], marks: u8) -> Option<(u32, String)> {
    let offers_h3 = alpn.iter().any(|p| p == "h3");
    (quic_judged(ua) && offers_h3 && !crate::tls_fp::has_alps(marks)).then(|| {
        (
            30,
            "QUIC ClientHello is not Chromium's: it offers h3 without ALPS, which Chromium's QUIC stack sends on every HTTP/3 connection".into(),
        )
    })
}

/// A QUIC connection whose first Initial was numbered 0 (`pn_zero`, this
/// connection's own sniffer record), under a judged Chromium UA (the gate is
/// [`quic_mismatch`]'s). quiche's first sending packet number is 1: every
/// Chrome 113-155 first flight captured starts at 1, while curl_cffi
/// (ngtcp2), curl over OpenSSL 3.5, quinn 0.11 and quic-go 0.54 start at 0
/// (neqo at 22 or 23). The number is in the AEAD nonce, so a decrypted
/// Initial numbered 0 was sent as 0; a lost first packet only hides it.
/// Points and reason.
pub(crate) fn quic_pn_mismatch(ua: &str, pn_zero: Option<bool>) -> Option<(u32, String)> {
    (pn_zero == Some(true) && quic_judged(ua)).then(|| {
        (
            30,
            "QUIC first Initial packet is numbered 0, not Chromium's: its QUIC stack numbers a connection's first packet 1".into(),
        )
    })
}

/// A QUIC ClientHello without GREASE (`tls_fp::ClientHello::has_grease`) under
/// a Safari UA whose QUIC stack was captured ([`safari_h3_judged`]). Apple's
/// sends GREASE in its cipher suites, extensions, groups and versions, in every
/// captured Safari 27.0 and iOS 18.x WebKit hello, though their transport
/// parameters differ. curl_cffi 0.16.3's safari184_ios, safari260 and
/// safari260_ios targets copy its JA4q and fixed extension order over HTTP/3
/// but send none, and no other captured QUIC stack greases its TLS hello
/// (Chromium greases its transport parameters instead). Nothing else is judged:
/// the parameters' order changes per connection and their set between iOS
/// releases. Points and reason.
pub(crate) fn webkit_quic_mismatch(ua: &str, tls_grease: bool) -> Option<(u32, String)> {
    (!tls_grease && safari_h3_judged(ua)).then(|| {
        (
            30,
            "QUIC ClientHello is not WebKit's: no GREASE in its cipher suites, extensions, groups or versions (Safari's QUIC stack sends it in all four)".into(),
        )
    })
}

/// A judged Safari UA ([`safari_judged`]) on iOS or iPadOS 18 or later, where
/// Safari's major is the OS's: its HTTP/3 page loads' hellos were captured,
/// the QUIC one and the `/ws` one (Safari 27.0 and an iOS 18 WebKit app).
/// macOS Safari's were not (nor iPadOS's desktop mode, which sends a Mac UA,
/// nor iOS 15.4-17's), so over HTTP/3 neither is judged under its UA.
pub(crate) fn safari_h3_judged(ua: &str) -> bool {
    safari_judged(ua)
        && ["(iPhone;", "(iPad;", "(iPod"]
            .iter()
            .any(|device| ua.contains(device))
        && safari_version(ua).is_some_and(|(major, _)| major >= 18)
}

/// The client's HTTP/2 connection preface, as far as it identifies the stack.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct H2Print {
    pub settings: Vec<(u16, u32)>,
    pub window_update: Option<u32>,
    pub priority_frames: u32,
    /// Pseudo-header order of the first request, e.g. `m,a,s,p`.
    pub pseudo: String,
}

impl H2Print {
    /// Akamai-style summary: `SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-order`.
    pub(crate) fn summary(&self) -> String {
        let settings: Vec<String> = self
            .settings
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect();
        format!(
            "{}|{}|{}|{}",
            settings.join(";"),
            self.window_update.unwrap_or(0),
            self.priority_frames,
            self.pseudo
        )
    }

    /// Parse the bytes a client sent first on a connection. `None` when they
    /// are not an HTTP/2 preface (HTTP/1.1).
    pub(crate) fn parse(prefix: &[u8]) -> Option<H2Print> {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let mut rest = prefix.strip_prefix(PREFACE)?;
        let mut print = H2Print::default();
        while rest.len() >= 9 {
            let len = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
            let (kind, flags) = (rest[3], rest[4]);
            let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
            let Some(payload) = rest.get(9..9 + len) else {
                // Long cookies or a padded request: the pseudo-headers come
                // first, so a cut HEADERS frame still names its order. Only a
                // complete order counts; a padded frame needs its length.
                if kind == 0x1 && flags & 0x08 == 0 {
                    print.pseudo = pseudo_order(flags, &rest[9..])
                        .filter(|order| order.split(',').count() == 4)
                        .unwrap_or_default();
                }
                break; // the rest was not kept
            };
            match kind {
                // SETTINGS, not the ACK
                0x4 if flags & 0x1 == 0 => {
                    print.settings.extend(payload.chunks_exact(6).map(|c| {
                        (
                            u16::from_be_bytes([c[0], c[1]]),
                            u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                        )
                    }))
                }
                0x8 if stream == 0 && len == 4 => {
                    print.window_update = Some(
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                            & 0x7fff_ffff,
                    )
                }
                0x2 => print.priority_frames += 1,
                0x1 => {
                    print.pseudo = pseudo_order(flags, payload).unwrap_or_default();
                    break;
                }
                _ => {}
            }
            rest = &rest[9 + len..];
        }
        Some(print)
    }
}

/// Pseudo-header order of one HEADERS block fragment. Only the first fields
/// are walked: pseudo-headers precede every regular field, and on a new
/// connection they come from the static table (`:authority` 1, `:method` 2–3,
/// `:path` 4–5, `:scheme` 6–7) or as literals with those names.
fn pseudo_order(flags: u8, payload: &[u8]) -> Option<String> {
    let mut p = payload;
    if flags & 0x08 != 0 {
        let pad = usize::from(*p.first()?);
        p = p.get(1..p.len().checked_sub(pad)?)?;
    }
    if flags & 0x20 != 0 {
        p = p.get(5..)?;
    }
    let mut order = Vec::new();
    while let Some(&b) = p.first() {
        if order.len() == 4 {
            break;
        }
        if b & 0xE0 == 0x20 {
            p = hpack_int(p, 5)?.1; // dynamic table size update
            continue;
        }
        let (indexed, prefix) = if b & 0x80 != 0 {
            (true, 7)
        } else if b & 0xC0 == 0x40 {
            (false, 6)
        } else {
            (false, 4)
        };
        let (index, rest) = hpack_int(p, prefix)?;
        p = rest;
        let tag = if index == 0 {
            let (name, huffman, rest) = hpack_string(p)?;
            p = rest;
            if huffman { None } else { literal_pseudo(name) }
        } else {
            static_pseudo(index)
        };
        if !indexed {
            p = hpack_string(p)?.2; // the value
        }
        match tag {
            Some(t) => order.push(t),
            None => break,
        }
    }
    Some(order.join(","))
}

fn static_pseudo(index: usize) -> Option<&'static str> {
    match index {
        1 => Some("a"),
        2 | 3 => Some("m"),
        4 | 5 => Some("p"),
        6 | 7 => Some("s"),
        _ => None,
    }
}

pub(crate) fn literal_pseudo(name: &[u8]) -> Option<&'static str> {
    match name {
        b":authority" => Some("a"),
        b":method" => Some("m"),
        b":path" => Some("p"),
        b":scheme" => Some("s"),
        _ => None,
    }
}

fn hpack_int(p: &[u8], bits: u8) -> Option<(usize, &[u8])> {
    let max = (1usize << bits) - 1;
    let mut value = usize::from(*p.first()?) & max;
    let mut rest = &p[1..];
    if value < max {
        return Some((value, rest));
    }
    let mut shift = 0;
    loop {
        let b = *rest.first()?;
        rest = &rest[1..];
        value += usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Some((value, rest));
        }
        if shift > 28 {
            return None;
        }
    }
}

fn hpack_string(p: &[u8]) -> Option<(&[u8], bool, &[u8])> {
    let huffman = *p.first()? & 0x80 != 0;
    let (len, rest) = hpack_int(p, 7)?;
    Some((rest.get(..len)?, huffman, rest.get(len..)?))
}

/// An HTTP/2 preface that the UA's family never sends. Points and reason.
pub(crate) fn h2_mismatch(ua: &str, print: &H2Print) -> Option<(u32, String)> {
    let family = ua_family(ua)?;
    if print.pseudo.is_empty() {
        return None;
    }
    let matches = match family {
        Family::Chromium => {
            print.pseudo == "m,a,s,p"
                && print.settings.contains(&(4, 6_291_456))
                && print.window_update == Some(15_663_105)
        }
        Family::Firefox => print.pseudo == "m,p,a,s",
        Family::WebKit => print.pseudo == "m,s,p,a" || print.pseudo == "m,s,a,p",
    };
    (!matches).then(|| {
        (
            25,
            format!(
                "HTTP/2 connection preface is not {}'s ({})",
                family.name(),
                print.summary()
            ),
        )
    })
}

/// An HTTP/3 request preface that Chromium's stack (quiche) never sends, under
/// a Chromium UA: pseudo-headers other than `m,a,s,p`, or SETTINGS without a
/// GREASE setting. Both are quiche constants on every build measured, 120 to
/// 155; no SETTINGS value is judged, so a changed constant cannot flag every
/// visit. SETTINGS not read yet leave only the order judged, an unread order
/// nothing. Android WebView is exempt, as in [`quic_mismatch`]. Points and
/// reason.
pub(crate) fn h3_mismatch(ua: &str, print: &crate::h3_tap::H3Print) -> Option<(u32, String)> {
    if ua_family(ua)? != Family::Chromium
        || ua.contains("; wv)")
        || crate::web_service::ua_major(ua, "Chrome/")? < 120
        || print.pseudo.is_empty()
    {
        return None;
    }
    let matches = print.pseudo == "m,a,s,p"
        && print
            .settings
            .as_ref()
            .is_none_or(|s| s.iter().any(|&(id, _)| crate::h3_tap::grease(id)));
    (!matches).then(|| {
        (
            25,
            format!(
                "HTTP/3 request preface is not Chromium's ({})",
                print.summary()
            ),
        )
    })
}

// ---------------------------------------------------------------------------
// Capture: the first bytes a client sends on a TLS connection.
// ---------------------------------------------------------------------------

/// Bytes kept per connection: the preface, SETTINGS, WINDOW_UPDATE and the
/// first HEADERS frame fit easily.
const PREFIX_BYTES: usize = 2048;

/// The first decrypted bytes of a connection, shared with its requests.
#[derive(Clone, Default)]
pub(crate) struct ConnPrefix {
    bytes: Arc<Mutex<Vec<u8>>>,
    full: Arc<AtomicBool>,
}

impl ConnPrefix {
    fn record(&self, data: &[u8]) {
        if self.full.load(Ordering::Relaxed) || data.is_empty() {
            return;
        }
        if let Ok(mut bytes) = self.bytes.lock() {
            let room = PREFIX_BYTES.saturating_sub(bytes.len());
            bytes.extend_from_slice(&data[..room.min(data.len())]);
            if bytes.len() >= PREFIX_BYTES {
                self.full.store(true, Ordering::Relaxed);
            }
        }
    }

    /// This connection's HTTP/2 fingerprint, if it speaks HTTP/2.
    pub(crate) fn h2_print(&self) -> Option<H2Print> {
        H2Print::parse(&self.bytes.lock().ok()?)
    }

    /// A connection whose client sent `bytes` first.
    #[cfg(test)]
    pub(crate) fn of(bytes: &[u8]) -> Self {
        let prefix = ConnPrefix::default();
        prefix.record(bytes);
        prefix
    }
}

/// A TLS stream that records what the client sends first.
pub(crate) struct Recorded<T> {
    inner: T,
    prefix: ConnPrefix,
}

impl<T: AsyncRead + Unpin> AsyncRead for Recorded<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            self.prefix.record(&buf.filled()[before..]);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Recorded<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The server name (SNI) a connection's ClientHello asked for, as the TLS
/// terminator saw it (`None` inside: no SNI sent). Every request of the
/// connection carries it as an extension: TCP through [`WithPrefix`], QUIC from
/// `h3_server`. A request without it was not judged (fail-open).
#[derive(Clone, Debug)]
pub(crate) struct TlsServerName(pub(crate) Option<Arc<str>>);

/// A server-side TLS stream that knows its client's SNI.
pub(crate) trait ServerNameOf {
    fn server_name(&self) -> Option<&str>;
}

impl<T> ServerNameOf for tokio_rustls::server::TlsStream<T> {
    fn server_name(&self) -> Option<&str> {
        self.get_ref().1.server_name()
    }
}

/// What a connection asked for before one of its requests: the page token of
/// the latest scanner page it was served, and whether it asked for anything but
/// that page and navigations to `/me`. Every request of the connection carries
/// it: TCP through [`WithPrefix`], QUIC from `h3_server`. No path, time or
/// count; a request without it is not judged (fail-open).
#[derive(Clone, Debug, Default)]
pub(crate) struct EarlierRequests {
    page: Option<Arc<str>>,
    other: bool,
}

impl EarlierRequests {
    /// The token of the latest scanner page served on the connection.
    pub(crate) fn page(&self) -> Option<&str> {
        self.page.as_deref()
    }

    /// Anything else was asked for on the connection: a decoy, script,
    /// stylesheet, font, `/ws` or `fetch()`, a prefetch or a `HEAD`, which a
    /// browser that rendered its page sends there; curl_cffi's `GET /` then
    /// `GET /me` sends none.
    pub(crate) fn other(&self) -> bool {
        self.other
    }
}

/// What a connection asked for so far, shared by its requests and dropped
/// with it.
#[derive(Clone, Default)]
pub(crate) struct ConnRequests(Arc<Mutex<EarlierRequests>>);

impl ConnRequests {
    /// Notes this request; returns what came before it. A scanner page
    /// (`GET /`, or `/index.html`, which `h3_server` serves it at too; not a
    /// prefetch) and a navigation to `/me` are not "other": curl_cffi sends
    /// one navigation per `GET /me`, and a person who reloads `/me` fetches
    /// no subresource either.
    pub(crate) fn note<B>(&self, req: &http::Request<B>) -> EarlierRequests {
        let headers = req.headers();
        let get =
            req.method() == http::Method::GET && !crate::web_service::prefetch_request(headers);
        let other = !match req.uri().path() {
            "/" | "/index.html" => get,
            "/me" => get && crate::web_service::navigation_request(headers),
            _ => false,
        };
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = seen.clone();
        seen.other |= other;
        before
    }

    /// The scanner page served on this connection minted `token`.
    pub(crate) fn served_page(&self, token: &str) {
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.page = Some(Arc::from(token));
    }
}

/// Wraps the TLS acceptor: each connection's stream records its first bytes
/// and each of its requests carries them as a [`ConnPrefix`] extension, with
/// the connection's [`TlsServerName`] and its [`EarlierRequests`].
#[derive(Clone)]
pub(crate) struct PrefixAcceptor<A> {
    inner: A,
}

impl<A> PrefixAcceptor<A> {
    pub(crate) fn new(inner: A) -> Self {
        PrefixAcceptor { inner }
    }
}

type Accepted<St, Sv> = Pin<Box<dyn Future<Output = io::Result<(St, Sv)>> + Send>>;

impl<I, S, A> axum_server::accept::Accept<I, S> for PrefixAcceptor<A>
where
    A: axum_server::accept::Accept<I, S>,
    A::Future: Send + 'static,
    A::Stream: ServerNameOf,
{
    type Stream = Recorded<A::Stream>;
    type Service = WithPrefix<A::Service>;
    type Future = Accepted<Self::Stream, Self::Service>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let accepted = self.inner.accept(stream, service);
        Box::pin(async move {
            let (stream, service) = accepted.await?;
            let prefix = ConnPrefix::default();
            let server_name = TlsServerName(stream.server_name().map(Arc::from));
            Ok((
                Recorded {
                    inner: stream,
                    prefix: prefix.clone(),
                },
                WithPrefix {
                    inner: service,
                    prefix,
                    server_name,
                    requests: ConnRequests::default(),
                },
            ))
        })
    }
}

#[derive(Clone)]
pub(crate) struct WithPrefix<S> {
    inner: S,
    prefix: ConnPrefix,
    server_name: TlsServerName,
    requests: ConnRequests,
}

impl<S, B> tower::Service<http::Request<B>> for WithPrefix<S>
where
    S: tower::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<B>) -> Self::Future {
        req.extensions_mut().insert(self.prefix.clone());
        req.extensions_mut().insert(self.server_name.clone());
        let earlier = self.requests.note(&req);
        req.extensions_mut().insert(earlier);
        req.extensions_mut().insert(self.requests.clone());
        self.inner.call(req)
    }
}

/// Did the kernel resend this accepted connection's SYN-ACK? Read at accept,
/// before the server has sent anything, so `tcpi_total_retrans` counts SYN-ACK
/// retransmits only (0 on a clean accept, 2 with the first SYN-ACKs dropped).
/// False off Linux and when the read fails.
#[cfg(target_os = "linux")]
pub(crate) fn synack_retransmitted(stream: &tokio::net::TcpStream) -> bool {
    use std::os::fd::AsRawFd;
    // SAFETY: getsockopt writes at most `len` bytes into a zeroed tcp_info
    // that lives across the call; a short write leaves the counter at 0.
    unsafe {
        let mut info: libc::tcp_info = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut len,
        ) == 0
            && info.tcpi_total_retrans > 0
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn synack_retransmitted(_: &tokio::net::TcpStream) -> bool {
    false
}

/// Karn's rule at the listener: before TLS starts, a connection whose SYN-ACK
/// was resent has its handshake RTT voided in the sniffer
/// ([`crate::p0f_fp::P0fFp::void_rtt`]): its ACK may answer either SYN-ACK,
/// so `ack - syn` can carry the 1 s retransmission timeout. Only removes a
/// sample, never adds a finding.
#[derive(Clone)]
pub(crate) struct KarnGate<A> {
    inner: A,
    fp: Arc<crate::p0f_fp::P0fFp>,
}

impl<A> KarnGate<A> {
    pub(crate) fn new(inner: A, fp: Arc<crate::p0f_fp::P0fFp>) -> Self {
        KarnGate { inner, fp }
    }
}

impl<S, A> axum_server::accept::Accept<tokio::net::TcpStream, S> for KarnGate<A>
where
    A: axum_server::accept::Accept<tokio::net::TcpStream, S>,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = A::Future;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        if synack_retransmitted(&stream)
            && let Ok(peer) = stream.peer_addr()
        {
            let ip = crate::web_service::canonical_ip(peer.ip());
            self.fp.void_rtt(ip, peer.port());
        }
        self.inner.accept(stream, service)
    }
}

/// Real ClientHellos (`tests/fixtures/*_client_hello.hex`, one TLS record each,
/// SNI `localhost`, or `testssl.sh` for Safari's): test grounding, not an
/// allow-list. `family` is the browser that sent the hello; tools and
/// impersonators have none. `ua` is what the client sends by default
/// (impersonators: the browser they copy).
#[cfg(test)]
pub(crate) mod captured {
    use super::Family;

    pub(crate) struct Hello {
        pub name: &'static str,
        pub hex: &'static str,
        pub ua: &'static str,
        pub family: Option<Family>,
        pub ja4: &'static str,
    }

    impl Hello {
        pub(crate) fn bytes(&self) -> Vec<u8> {
            hex::decode(self.hex.trim()).unwrap()
        }

        pub(crate) fn parse(&self) -> crate::tls_fp::ClientHello {
            crate::tls_fp::parse_client_hello(&self.bytes())
                .unwrap_or_else(|| panic!("{} does not parse", self.name))
        }
    }

    pub(crate) fn get(name: &str) -> &'static Hello {
        HELLOS.iter().find(|h| h.name == name).unwrap()
    }

    /// Full Chrome 155's WebSocket connections, a fresh hello and a resumed one
    /// (PSK), from a page loaded over plain HTTP, as an HTTP/3 page load has no
    /// TCP session yet. Not in [`HELLOS`]: they offer only http/1.1, which a
    /// Chromium connection's own hello never does.
    pub(crate) const CHROME155_WS: [&str; 2] = [
        include_str!("../tests/fixtures/chrome155_ws_client_hello_full.hex"),
        include_str!("../tests/fixtures/chrome155_ws_client_hello_resumed.hex"),
    ];

    pub(crate) fn chrome155_ws() -> [crate::tls_fp::ClientHello; 2] {
        CHROME155_WS.map(|hex| {
            crate::tls_fp::parse_client_hello(&hex::decode(hex.trim()).unwrap()).unwrap()
        })
    }

    /// The same Chrome's WebSocket hello with `--cipher-suite-blacklist`
    /// (`chrome155_full_blacklist`'s nine suites), SNI `localhost`.
    pub(crate) const CHROME155_WS_BLACKLIST: &str =
        include_str!("../tests/fixtures/chrome155_ws_client_hello_blacklist.hex");

    macro_rules! hello {
        ($name:literal, $ua:expr, $family:expr, $ja4:literal) => {
            Hello {
                name: $name,
                hex: include_str!(concat!("../tests/fixtures/", $name, "_client_hello.hex")),
                ua: $ua,
                family: $family,
                ja4: $ja4,
            }
        };
    }

    const FIREFOX: Option<Family> = Some(Family::Firefox);
    const CHROMIUM: Option<Family> = Some(Family::Chromium);
    const WEBKIT: Option<Family> = Some(Family::WebKit);

    pub(crate) const HELLOS: &[Hello] = &[
        hello!(
            "firefox158",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            FIREFOX,
            "t13d1517h2_8daaf6152771_3cbfd9057e0d"
        ),
        // Resumption: 0x0023 gone, pre_shared_key (0x0029) last.
        hello!(
            "firefox158_resumed",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            FIREFOX,
            "t13d1517h2_8daaf6152771_e6dcd7ae0a9e"
        ),
        // The same build with privacy.resistFingerprinting: TLS unchanged.
        hello!(
            "firefox158_rfp",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            FIREFOX,
            "t13d1517h2_8daaf6152771_3cbfd9057e0d"
        ),
        // security.tls.version.max = 3: TLS 1.2 only, record_size_limit 0x4000.
        hello!(
            "firefox158_tls12",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            FIREFOX,
            "t12d1211h2_d34a8e72043a_810e2f290f6f"
        ),
        // A hardened profile: HTTP/2, delegated credentials, ML-KEM and six
        // suites off, resistFingerprinting on.
        hello!(
            "firefox158_hardened_h1",
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
            FIREFOX,
            "t13d1015h1_d8a25a6f0155_bb4a5289efab"
        ),
        hello!(
            "firefox153esr",
            "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0",
            FIREFOX,
            "t13d1617h2_86a278354501_3cbfd9057e0d"
        ),
        hello!(
            "firefox140esr",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            FIREFOX,
            "t13d1717h2_5b57614c22b0_3cbfd9057e0d"
        ),
        hello!(
            "firefox128esr",
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
            FIREFOX,
            "t13d1715h2_5b57614c22b0_5c2c66f702b0"
        ),
        hello!(
            "firefox115esr",
            "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0",
            FIREFOX,
            "t13d1715h2_5b57614c22b0_3d5424432f57"
        ),
        // Tor Browser 15.0.26 (ESR 140). Since 14.0 its HTTP UA carries the
        // real OS family, with rv frozen to the ESR major.
        hello!(
            "torbrowser15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
            FIREFOX,
            "t13d1715h2_5b57614c22b0_a54fffd0eb61"
        ),
        // SeaMonkey 2.53.24 (its own NSS build), with the UA of its
        // Firefox-compatible mode.
        hello!(
            "seamonkey25324",
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0 SeaMonkey/2.53.24",
            FIREFOX,
            "t13d1614h2_d1b8a65e4a1b_d267a5f792d4"
        ),
        // chrome-headless-shell 155, the tests/browser Chrome.
        hello!(
            "chrome155",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/155.0.0.0 Safari/537.36",
            CHROMIUM,
            "t13d1516h2_8daaf6152771_806a8c22fdea"
        ),
        // Full Chrome for Testing 155 without field trials: + 0xca34.
        hello!(
            "chrome155_full",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            CHROMIUM,
            "t13d1517h2_8daaf6152771_cb7bf5808d99"
        ),
        // Resumed, with the field-trial extensions: + 0x12e0, 0xca34, PSK.
        hello!(
            "chrome155_full_resumed",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            CHROMIUM,
            "t13d1519h2_8daaf6152771_3d1b1b7bef36"
        ),
        // `--cipher-suite-blacklist` without the six CBC and RSA suites:
        // nine left, another cipher hash.
        hello!(
            "chrome155_full_blacklist",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
            CHROMIUM,
            "t13d0918h2_f91f431d341e_4980c97edce0"
        ),
        hello!(
            "edge156",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0",
            CHROMIUM,
            "t13d1516h2_8daaf6152771_806a8c22fdea"
        ),
        hello!(
            "brave198",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            CHROMIUM,
            "t13d1516h2_8daaf6152771_806a8c22fdea"
        ),
        // curl_cffi 0.16.3 (curl-impersonate): Chromium's JA4 without the
        // sig-alg GREASE, and Firefox 140's.
        hello!(
            "curlcffi0163_chrome150",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
            None,
            "t13d1516h2_8daaf6152771_806a8c22fdea"
        ),
        // An older chrome target: ALPS under the old codepoint 0x4469.
        hello!(
            "curlcffi0163_chrome131",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            None,
            "t13d1516h2_8daaf6152771_02713d6af862"
        ),
        hello!(
            "curlcffi0163_firefox147",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0",
            None,
            "t13d1717h2_5b57614c22b0_3cbfd9057e0d"
        ),
        hello!(
            "curl814",
            "curl/8.14.1",
            None,
            "t13d3013h2_1d37bd780c83_8537cf56674e"
        ),
        // urllib (OpenSSL 3.5's default hello, no ALPN).
        hello!(
            "python313",
            "Python-urllib/3.13",
            None,
            "t13d301200_1d37bd780c83_ecd0401ec68b"
        ),
        // https.get, which sends no User-Agent.
        hello!("node2220", "", None, "t13d521100_b262b3658495_8e6e362c5eac"),
        hello!(
            "go124",
            "Go-http-client/2.0",
            None,
            "t13d1311h2_f57a46bbacb6_e7c285222651"
        ),
        // GnuTLS 3.8.9: record_size_limit, like NSS, and no ALPN.
        hello!(
            "wget125",
            "Wget/1.25.0",
            None,
            "t13d291300_723694b0fccc_899037bd0b8c"
        ),
        // Real Safari, from testssl.sh 3.3dev etc/client-simulation.wiresharked.txt
        // (commit 56697cee48, https://github.com/testssl/testssl.sh), with the
        // client random, session ID and key shares zeroed. The UAs are Safari's
        // own shape for that version; they were not captured with the hellos.
        hello!(
            "safari154_macos",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.4 Safari/605.1.15",
            WEBKIT,
            "t13d2014h2_a09f3c656075_14788d8d241b"
        ),
        hello!(
            "safari184_ios",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1",
            WEBKIT,
            "t13d2014h2_a09f3c656075_e42f34c56612"
        ),
        // 26.4 drops the padding extension (the PQ key share makes the hello
        // 1528 bytes long): one extension fewer.
        hello!(
            "safari264_macos",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Safari/605.1.15",
            WEBKIT,
            "t13d2013h2_a09f3c656075_7f0f34a4126d"
        ),
        hello!(
            "safari264_ios",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.4 Mobile/15E148 Safari/604.1",
            WEBKIT,
            "t13d2013h2_a09f3c656075_7f0f34a4126d"
        ),
        // iOS Safari 27.0, client random, session ID and key shares zeroed, SNI
        // renamed. The page's own connection, 26.4's JA4; then a WebSocket's,
        // http/1.1 alone, as Safari also sends every connection to a host it
        // stopped speaking h2 with.
        hello!(
            "safari270_ios",
            IPHONE_SAFARI_27,
            WEBKIT,
            "t13d2013h2_a09f3c656075_7f0f34a4126d"
        ),
        hello!(
            "safari270_ios_ws",
            IPHONE_SAFARI_27,
            WEBKIT,
            "t13d2013h1_a09f3c656075_7f0f34a4126d"
        ),
        // An iOS 18 WebKit app's WebSocket hello (its UA was not Safari's
        // own; Safari 18 shares the stack): 18.4's page JA4 with http/1.1.
        hello!(
            "webkit_ios18_ws",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
            WEBKIT,
            "t13d2014h1_a09f3c656075_e42f34c56612"
        ),
    ];

    /// iOS Safari 27.0's UA (its OS token is frozen at 18_6).
    pub(crate) const IPHONE_SAFARI_27: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1";
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
    const FIREFOX: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0";
    const IPHONE_CHROME: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1";

    /// The HTTP/2 preface full Chrome 155 sent (`chrome155_h2_prefix.hex`).
    pub(crate) fn chrome_prefix() -> Vec<u8> {
        hex::decode(include_str!("../tests/fixtures/chrome155_h2_prefix.hex").trim()).unwrap()
    }

    /// An HTTP/2 preface with one SETTINGS frame and one HEADERS frame whose
    /// pseudo-headers come from the static table in `order`.
    pub(crate) fn preface(settings: &[(u16, u32)], order: &[u8]) -> Vec<u8> {
        let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let payload: Vec<u8> = settings
            .iter()
            .flat_map(|(k, v)| [k.to_be_bytes().as_slice(), v.to_be_bytes().as_slice()].concat())
            .collect();
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[0x4, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&payload);
        let block: Vec<u8> = order.iter().map(|i| 0x80 | i).chain([0x80 | 31]).collect();
        out.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&[0x1, 0x5, 0, 0, 0, 1]);
        out.extend_from_slice(&block);
        out
    }

    #[test]
    fn chrome_155_capture_parses_to_its_known_fingerprint() {
        let print = H2Print::parse(&chrome_prefix()).unwrap();
        assert_eq!(
            print.summary(),
            "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        );
        assert_eq!(h2_mismatch(CHROME, &print), None);
        // The same stack under a Firefox UA is Chromium in disguise.
        let (points, reason) = h2_mismatch(FIREFOX, &print).unwrap();
        assert_eq!(points, 25);
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "protocol.h2_fingerprint"
        );
    }

    #[test]
    fn pseudo_header_order_identifies_the_family() {
        let chrome_settings = [(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)];
        // m,p,s,a: what curl sends.
        let mut curl =
            H2Print::parse(&preface(&[(3, 100), (4, 33_554_432)], &[2, 4, 7, 1])).unwrap();
        assert_eq!(curl.pseudo, "m,p,s,a");
        assert!(h2_mismatch(CHROME, &curl).is_some());
        // Chrome's order but another client's SETTINGS and no WINDOW_UPDATE.
        curl = H2Print::parse(&preface(&chrome_settings[..2], &[2, 1, 7, 4])).unwrap();
        assert!(h2_mismatch(CHROME, &curl).is_some());
        let firefox = H2Print::parse(&preface(&[(1, 65_536)], &[2, 4, 1, 7])).unwrap();
        assert_eq!(h2_mismatch(FIREFOX, &firefox), None);
        // Every iOS browser runs on WebKit's stack.
        let webkit = H2Print::parse(&preface(&[(2, 0)], &[2, 7, 4, 1])).unwrap();
        assert_eq!(h2_mismatch(IPHONE_CHROME, &webkit), None);
        assert!(h2_mismatch(FIREFOX, &webkit).is_some());
    }

    #[test]
    fn a_first_request_longer_than_the_kept_bytes_still_names_its_order() {
        // curl's order, its HEADERS frame cut by the prefix limit (cookies).
        let mut long = preface(&[(3, 100), (4, 33_554_432)], &[2, 4, 7, 1]);
        let headers = long.len() - 5 - 9;
        long[headers + 1] = 0x10; // 4,100 bytes announced
        let cut = H2Print::parse(&long).unwrap();
        assert_eq!(cut.pseudo, "m,p,s,a");
        assert!(h2_mismatch(CHROME, &cut).is_some());
        // Cut inside the pseudo-headers, it names none.
        let cut = H2Print::parse(&long[..long.len() - 2]).unwrap();
        assert!(cut.pseudo.is_empty());
        assert_eq!(h2_mismatch(CHROME, &cut), None);
    }

    #[test]
    fn non_h2_and_unknown_uas_are_not_judged() {
        assert_eq!(H2Print::parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), None);
        let truncated = &chrome_prefix()[..60];
        let print = H2Print::parse(truncated).unwrap();
        assert!(print.pseudo.is_empty());
        assert_eq!(h2_mismatch(CHROME, &print), None, "no HEADERS seen yet");
        let any = H2Print::parse(&chrome_prefix()).unwrap();
        assert_eq!(h2_mismatch("curl/8.0", &any), None);
    }

    /// A captured hello's cipher suites, as the parser hands them over.
    fn suites(name: &str) -> Vec<u16> {
        captured::get(name).parse().ciphers
    }

    /// Its [`non_chromium_suites`] bit.
    fn non_chromium(name: &str) -> bool {
        non_chromium_suites(suites(name))
    }

    #[test]
    fn ja4_cipher_set_must_be_chromium_under_a_chromium_ua() {
        use crate::tls_fp::{MARK_ALPS_NEW, MARK_RECORD_SIZE_LIMIT};
        let (chrome, curl) = (non_chromium("chrome155"), non_chromium("curl814"));
        assert!(!chrome && curl);
        // The marks are judged under a Firefox UA only.
        for marks in [
            None,
            Some(0),
            Some(MARK_ALPS_NEW),
            Some(MARK_RECORD_SIZE_LIMIT),
        ] {
            let mismatch = |ja4, foreign| ja4_mismatch(CHROME, ja4, foreign, marks, true);
            // Chrome 155 headless shell / Edge 156 / Brave, fresh; curl_cffi chrome identical.
            assert_eq!(
                mismatch("t13d1516h2_8daaf6152771_806a8c22fdea", chrome),
                None
            );
            // Only the ALPN and the cipher suites are judged, never JA4_c.
            for other_chromium in [
                "t13d1518h2_8daaf6152771_4980c97edce0", // full Chrome 155, fresh (+0x12e0, 0xca34)
                "t13d1519h2_8daaf6152771_3d1b1b7bef36", // full Chrome 155, resumed
                "t13d1517h2_8daaf6152771_a87ad97598a9", // Brave, resumed
            ] {
                assert_eq!(mismatch(other_chromium, chrome), None, "{other_chromium}");
            }
            // With 3DES, as builds before Chrome 93 sent.
            let with_3des = non_chromium_suites([suites("chrome155"), vec![0x000a]].concat());
            assert_eq!(mismatch("t13d1616h2_46e7e9700bed_x", with_3des), None);
            // curl (OpenSSL) under a Chrome UA.
            let (points, reason) = mismatch("t13d3013h2_1d37bd780c83_8537cf56674e", curl).unwrap();
            assert_eq!(points, 30);
            assert!(
                reason.starts_with("TLS ClientHello is not Chromium's"),
                "{reason}"
            );
            assert_eq!(
                crate::bot_score::detection_signal(&reason).code,
                "protocol.tls_fingerprint"
            );
            // Chrome always offers h2 first.
            assert!(mismatch("t13d1516h1_8daaf6152771_x", chrome).is_some());
            // QUIC is not judged here.
            assert_eq!(mismatch("q13d0310h3_55b375c5d22e_x", curl), None);
        }
        // Under a Firefox UA the cipher set is never judged, only the marks,
        // and only when this connection's own hello was read.
        let curl_ja4 = "t13d3013h2_1d37bd780c83_8537cf56674e";
        assert_eq!(ja4_mismatch(FIREFOX, curl_ja4, curl, None, true), None);
        let (points, reason) = ja4_mismatch(FIREFOX, curl_ja4, curl, Some(0), true).unwrap();
        assert_eq!(points, 30);
        assert!(reason.contains("record_size_limit"), "{reason}");
        assert_eq!(
            ja4_mismatch("curl/8.0", curl_ja4, curl, Some(0), true),
            None
        );
    }

    #[test]
    fn a_chromium_hello_is_judged_by_its_suite_set_not_the_cipher_hash() {
        // Full Chrome 155 with `--cipher-suite-blacklist`: nine of its 15
        // suites, a cipher hash no reference has, on its own connection and
        // on its WebSocket ones.
        let own = captured::get("chrome155_full_blacklist");
        let own_suites = own.parse().ciphers;
        assert_eq!(own_suites.len(), 9);
        assert!(own_suites.iter().all(|s| suites("chrome155").contains(s)));
        let outside = non_chromium_suites(own_suites.clone());
        assert!(!outside);
        let marks = Some(own.parse().marks());
        assert_eq!(ja4_mismatch(own.ua, own.ja4, outside, marks, true), None);
        let ws = crate::tls_fp::parse_client_hello(
            &hex::decode(captured::CHROME155_WS_BLACKLIST.trim()).unwrap(),
        )
        .unwrap();
        let ws_ja4 = crate::tls_fp::ja4(&ws).0;
        assert_eq!(ws_ja4, "t13d0917h1_f91f431d341e_2295c334e001");
        assert_eq!(ws.ciphers, own_suites);
        let ws_marks = Some(ws.marks());
        let ws_outside = non_chromium_suites(ws.ciphers.clone());
        assert_eq!(
            ja4_mismatch(CHROME, &ws_ja4, ws_outside, ws_marks, false),
            None
        );
        // A missing suite never counts: every one of Chromium's taken out in
        // turn, and none left.
        let chrome = suites("chrome155");
        for drop in &chrome {
            let fewer = chrome.iter().copied().filter(|s| s != drop);
            assert!(!non_chromium_suites(fewer), "{drop:#06x}");
        }
        assert!(!non_chromium_suites([]));
        // One suite outside the set does, whatever the hash: Go's 0xc009 and
        // 0xc00a, or RC4, beside Chrome's own suites.
        for extra in [0xc009, 0xc00a, 0x0005] {
            assert!(non_chromium_suites([chrome.clone(), vec![extra]].concat()));
        }
        let (points, reason) =
            ja4_mismatch(CHROME, "t13d1616h2_8daaf6152771_y", true, None, true).unwrap();
        assert_eq!(points, 30);
        assert!(
            reason.starts_with("TLS ClientHello is not Chromium's"),
            "{reason}"
        );
        let (points, reason) =
            ja4_mismatch(CHROME, "t13d1616h1_8daaf6152771_y", true, None, false).unwrap();
        assert_eq!(points, 30);
        assert!(
            reason.starts_with("TLS ClientHello on this page's WebSocket connections"),
            "{reason}"
        );
        // Under a Safari UA the WebKit cipher hash is still the reference.
        let safari = captured::get("safari264_macos");
        assert!(non_chromium("safari264_macos"));
        assert_eq!(ja4_mismatch(safari.ua, safari.ja4, true, None, true), None);
        assert!(ja4_mismatch(safari.ua, own.ja4, outside, None, true).is_some());
    }

    #[test]
    fn rustls_falls_outside_the_set_by_its_renegotiation_scsv() {
        // rustls as a client (reqwest's and hyper-rustls's stack): its nine
        // suites are Chromium's, but with TLS 1.2 on, the default, it also
        // offers TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff).
        let hello = |versions: &[&'static rustls::SupportedProtocolVersion]| {
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            let mut conn =
                rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                    .unwrap();
            let mut out = Vec::new();
            conn.write_tls(&mut out).unwrap();
            crate::tls_fp::parse_client_hello(&out).unwrap()
        };
        let chrome = suites("chrome155");
        let default = hello(rustls::DEFAULT_VERSIONS);
        assert!(!default.has_grease);
        let (scsv, rest): (Vec<u16>, Vec<u16>) =
            default.ciphers.iter().partition(|&&s| s == 0x00ff);
        assert_eq!((scsv.len(), rest.len()), (1, 9));
        assert!(rest.iter().all(|s| chrome.contains(s)));
        assert!(non_chromium_suites(default.ciphers.clone()));
        let ja4 = crate::tls_fp::ja4(&default).0;
        let (points, reason) = ja4_mismatch(CHROME, &ja4, true, None, true).unwrap();
        assert_eq!(points, 30);
        assert!(
            reason.starts_with("TLS ClientHello is not Chromium's"),
            "{reason}"
        );
        // TLS 1.3 only: no SCSV, the nine alone pass, left to the no-GREASE
        // rule.
        let tls13 = hello(&[&rustls::version::TLS13]);
        assert_eq!(tls13.ciphers, rest);
        assert!(!non_chromium_suites(tls13.ciphers));
    }

    #[test]
    fn a_websocket_hello_is_judged_by_its_cipher_set_only() {
        let [full, resumed] = captured::chrome155_ws();
        for (ch, prefix) in [
            (&full, "t13d1517h1_8daaf6152771_"),
            (&resumed, "t13d1518h1_8daaf6152771_"),
        ] {
            let ja4 = crate::tls_fp::ja4(ch).0;
            assert!(ja4.starts_with(prefix), "{ja4}");
            assert_eq!(ch.alpns, ["http/1.1"]);
            assert!(ch.has_grease && !ch.alps, "{ja4}");
            assert_eq!(ch.has_psk, std::ptr::eq(ch, &resumed));
            let marks = Some(ch.marks());
            let outside = non_chromium_suites(ch.ciphers.clone());
            assert!(!outside, "{ja4}");
            assert_eq!(
                ja4_mismatch(CHROME, &ja4, outside, marks, false),
                None,
                "{ja4}"
            );
            // On the connection's own hello the ALPN rule still holds.
            assert!(
                ja4_mismatch(CHROME, &ja4, outside, marks, true).is_some(),
                "{ja4}"
            );
            // Chromium's marks under a Firefox UA: no record_size_limit, so
            // not NSS, whatever the ALPN.
            let (points, reason) = ja4_mismatch(FIREFOX, &ja4, outside, marks, false).unwrap();
            assert_eq!(points, 30);
            assert!(reason.contains("record_size_limit"), "{reason}");
            // Under a Safari UA, Chromium's suites are not WebKit's.
            let safari = captured::IPHONE_SAFARI_27;
            let (_, reason) = ja4_mismatch(safari, &ja4, outside, marks, false).unwrap();
            assert!(
                reason.starts_with(
                    "TLS ClientHello on this page's WebSocket connections is not WebKit's"
                ),
                "{reason}"
            );
        }
        // Another cipher set on the page's /ws connections, under a Chromium UA.
        let (points, reason) = ja4_mismatch(
            CHROME,
            "t13d1517h1_1d37bd780c83_x",
            non_chromium("curl814"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(points, 30);
        assert!(
            reason.starts_with("TLS ClientHello on this page's WebSocket connections is not Chromium's (JA4 t13d1517h1_1d37bd780c83_x)"),
            "{reason}"
        );
        let signal = crate::bot_score::detection_signal(&reason);
        assert_eq!(signal.code, "protocol.tls_fingerprint");
        assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        // An h2-first /ws hello with Chromium's cipher set is not judged by
        // its ALPN either.
        assert_eq!(
            ja4_mismatch(
                CHROME,
                "t13d1516h2_8daaf6152771_x",
                non_chromium("chrome155"),
                None,
                false
            ),
            None
        );
    }

    // Chromium UAs the QUIC rules judge, and two they do not.
    const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0";
    const OPERA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 OPR/120.0.0.0";
    const SAMSUNG: &str = "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/155.0.0.0 Mobile Safari/537.36";
    const ANDROID: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36";
    const WEBVIEW: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
    const CHROME_112: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Safari/537.36";

    #[test]
    fn quic_transport_parameters_must_be_quiche_s_under_a_chromium_ua() {
        use crate::quic_fp::tests::{CHROME_HELLOS, fixture_tps};
        use crate::quic_fp::{QUIC_V1, parse_transport_parameters};
        let tps = |name| parse_transport_parameters(&fixture_tps(name)).unwrap();
        for name in CHROME_HELLOS {
            for ua in [CHROME, EDGE, OPERA, SAMSUNG, ANDROID] {
                assert_eq!(
                    quic_mismatch(ua, QUIC_V1, Some(&tps(name))),
                    None,
                    "{name} under {ua}"
                );
            }
        }
        let (points, reason) =
            quic_mismatch(CHROME, QUIC_V1, Some(&tps("curl8.14_openssl3.5"))).unwrap();
        assert_eq!(points, 30);
        assert_eq!(
            reason,
            "QUIC transport parameters are not Chromium's (no GREASE parameter; no version list with a reserved version)"
        );
        let signal = crate::bot_score::detection_signal(&reason);
        assert_eq!(signal.code, "protocol.quic_fingerprint");
        assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        for name in ["quinn0.11", "quic-go0.54"] {
            assert_eq!(
                quic_mismatch(CHROME, QUIC_V1, Some(&tps(name))),
                Some((
                    30,
                    "QUIC transport parameters are not Chromium's (no version list with a reserved version)".into()
                )),
                "{name}"
            );
        }
        // Not judged: before the oldest measured build, other families, every
        // iOS browser (WebKit's stack) and Android WebView.
        for ua in [CHROME_112, FIREFOX, IPHONE_CHROME, WEBVIEW, "curl/8.14.1"] {
            assert_eq!(
                quic_mismatch(ua, QUIC_V1, Some(&tps("curl8.14_openssl3.5"))),
                None,
                "{ua}"
            );
        }
        // Firefox under a Chrome UA passes only because its private parameter
        // 0xff02de1a happens to have the GREASE form; client hints catch that
        // disguise instead.
        assert_eq!(
            quic_mismatch(CHROME, QUIC_V1, Some(&tps("firefox158"))),
            None
        );
    }

    #[test]
    fn a_sorted_quic_hello_is_a_template_under_a_chromium_ua() {
        use crate::quic_fp::tests::CHROME_HELLOS;
        use crate::quic_hello::tests::fixture_hello;
        let sorted = |name: &str| {
            crate::tls_fp::parse_handshake_clienthello(&fixture_hello(name))
                .unwrap()
                .extensions_ascending()
        };
        for name in CHROME_HELLOS {
            for ua in [CHROME, EDGE, OPERA, SAMSUNG, ANDROID] {
                assert_eq!(
                    quic_hello_mismatch(ua, sorted(name)),
                    None,
                    "{name} under {ua}"
                );
            }
        }
        const CURL_CFFI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
        let cffi = sorted("curlcffi0163_chrome150");
        for ua in [CURL_CFFI, CHROME, EDGE, ANDROID] {
            let (points, reason) = quic_hello_mismatch(ua, cffi).expect(ua);
            assert_eq!(points, 45);
            assert_eq!(
                reason,
                "QUIC ClientHello is not Chromium's: its extensions are in ascending codepoint order, a fixed template (Chromium shuffles them on every connection)"
            );
            let signal = crate::bot_score::detection_signal(&reason);
            assert_eq!(signal.code, "protocol.quic_fingerprint");
            assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        }
        // Not judged: before the oldest measured build, other families, every
        // iOS browser (WebKit's stack) and Android WebView, as in
        // `quic_mismatch`.
        for ua in [
            CHROME_112,
            FIREFOX,
            SAFARI_26,
            IPHONE_CHROME,
            WEBVIEW,
            "curl/8.14.1",
        ] {
            assert_eq!(quic_hello_mismatch(ua, cffi), None, "{ua}");
        }
        // Firefox under a Chrome UA: NSS shuffles neqo's hello.
        assert_eq!(quic_hello_mismatch(CHROME, sorted("firefox158")), None);
    }

    #[test]
    fn a_quic_hello_without_alps_is_not_chromium_s_under_a_chromium_ua() {
        use crate::quic_fp::tests::CHROME_HELLOS;
        use crate::quic_hello::tests::tapped;
        use crate::tls_fp::{MARK_ALPS_NEW, MARK_ALPS_OLD};
        let judged = |ua: &str, name: &str| {
            let hello = tapped(name);
            quic_alps_mismatch(ua, &hello.alpn, hello.marks)
        };
        // Chrome 113-131 send the draft codepoint, 142 and 155 the new one;
        // curl_cffi copies it.
        for name in CHROME_HELLOS.into_iter().chain(["curlcffi0163_chrome150"]) {
            for ua in [CHROME, EDGE, OPERA, SAMSUNG, ANDROID] {
                assert_eq!(judged(ua, name), None, "{name} under {ua}");
            }
        }
        // Firefox's neqo passes `quic_mismatch` (its private parameter has the
        // GREASE form) and shuffles its extensions: only ALPS tells it apart.
        for name in [
            "quinn0.11",
            "quic-go0.54",
            "curl8.14_openssl3.5",
            "firefox158",
        ] {
            let (points, reason) = judged(CHROME, name).expect(name);
            assert_eq!(points, 30);
            assert_eq!(
                reason,
                "QUIC ClientHello is not Chromium's: it offers h3 without ALPS, which Chromium's QUIC stack sends on every HTTP/3 connection"
            );
            let signal = crate::bot_score::detection_signal(&reason);
            assert_eq!(signal.code, "protocol.quic_fingerprint");
            assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        }
        let h3 = ["h3".to_owned()];
        // Either codepoint, alone, is ALPS.
        assert_eq!(quic_alps_mismatch(CHROME, &h3, MARK_ALPS_OLD), None);
        assert_eq!(quic_alps_mismatch(CHROME, &h3, MARK_ALPS_NEW), None);
        assert!(quic_alps_mismatch(CHROME, &h3, 0).is_some());
        // quiche asks for ALPS only beside h3.
        assert_eq!(quic_alps_mismatch(CHROME, &["h3-29".to_owned()], 0), None);
        assert_eq!(quic_alps_mismatch(CHROME, &[], 0), None);
        // Not judged: before the oldest measured build, other families, every
        // iOS browser (WebKit's stack) and Android WebView, as in
        // `quic_mismatch`.
        for ua in [
            CHROME_112,
            FIREFOX,
            SAFARI_26,
            IPHONE_CHROME,
            WEBVIEW,
            "curl/8.14.1",
        ] {
            assert_eq!(quic_alps_mismatch(ua, &h3, 0), None, "{ua}");
        }
    }

    #[test]
    fn a_first_initial_numbered_zero_is_not_chromium_s_under_a_chromium_ua() {
        const REASON: &str = "QUIC first Initial packet is numbered 0, not Chromium's: its QUIC stack numbers a connection's first packet 1";
        for ua in [CHROME, EDGE, OPERA, SAMSUNG, ANDROID] {
            assert_eq!(
                quic_pn_mismatch(ua, Some(true)),
                Some((30, REASON.into())),
                "{ua}"
            );
            // Chrome's first packet is 1; a lost one or none read says nothing.
            assert_eq!(quic_pn_mismatch(ua, Some(false)), None, "{ua}");
            assert_eq!(quic_pn_mismatch(ua, None), None, "{ua}");
        }
        let signal = crate::bot_score::detection_signal(REASON);
        assert_eq!(signal.code, "protocol.quic_fingerprint");
        assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        // Not judged, as in `quic_mismatch`: Safari and every iOS browser
        // (Apple's stack, first packet number not captured), Firefox (neqo),
        // Android WebView, builds before the oldest measured.
        for ua in [
            CHROME_112,
            FIREFOX,
            SAFARI_26,
            captured::IPHONE_SAFARI_27,
            IPHONE_26,
            IPHONE_18,
            IPHONE_CHROME,
            IPHONE_EDGE,
            WEBVIEW,
            "curl/8.14.1",
        ] {
            assert_eq!(quic_pn_mismatch(ua, Some(true)), None, "{ua}");
        }
    }

    #[test]
    fn a_draft_version_under_a_chromium_ua_is_another_quic_stack() {
        use crate::quic_fp::{QUIC_V1, QuicTps};
        let quiche = QuicTps {
            grease: true,
            version_info: true,
            reserved_version: Some(true),
        };
        let reason = |version, tps| quic_mismatch(CHROME, version, tps).map(|(_, r)| r);
        // quiche's parameters, but on a draft connection: no Chrome does that.
        assert_eq!(
            quic_mismatch(CHROME, 0xff00_001d, Some(&quiche)),
            Some((
                30,
                "QUIC transport parameters are not Chromium's (draft version ff00001d)".into()
            ))
        );
        // No parameters read: nothing is judged, not even the version.
        assert_eq!(reason(QUIC_V1, None), None);
        assert_eq!(reason(0xff00_0022, None), None);
        // A malformed version list is unknown, not missing.
        let malformed = QuicTps {
            reserved_version: None,
            ..quiche
        };
        assert_eq!(reason(QUIC_V1, Some(&malformed)), None);
        assert_eq!(quic_mismatch(FIREFOX, 0xff00_001d, None), None);
    }

    #[test]
    fn http3_preface_must_be_quiche_s_under_a_chromium_ua() {
        use crate::h3_tap::H3Print;
        use crate::h3_tap::tests::print;
        const CHROME_120: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        const CHROME_119: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
        const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15";
        const WEBVIEW: &str = "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36";
        for name in [
            "chrome120_headless_shell",
            "chrome155_headless_shell",
            "chrome155_full",
        ] {
            for ua in [CHROME, CHROME_120] {
                assert_eq!(h3_mismatch(ua, &print(name)), None, "{name} under {ua}");
            }
            // SETTINGS not read yet: the order alone passes.
            let early = H3Print {
                settings: None,
                ..print(name)
            };
            assert_eq!(h3_mismatch(CHROME, &early), None, "{name}");
        }
        // curl_cffi's current Chrome profiles copy both (a known limit).
        assert_eq!(h3_mismatch(CHROME, &print("curlcffi0163_chrome146")), None);

        for (name, summary) in [
            ("curl8.14", "6:4611686018427387903;1:0;7:0|m,s,a,p"),
            (
                "quinn0.11",
                "G;6:4611686018427387903;8:0;727725890:0;51:0;727725891:0|m,s,a,p",
            ),
            ("quic-go0.54", "-|a,m,p,s"),
            (
                "curlcffi0163_chrome142",
                "6:4611686018427387903;1:0;7:0|m,a,s,p",
            ),
        ] {
            let found = h3_mismatch(CHROME, &print(name));
            let reason = format!("HTTP/3 request preface is not Chromium's ({summary})");
            assert_eq!(found, Some((25, reason.clone())), "{name}");
            let signal = crate::bot_score::detection_signal(&reason);
            assert_eq!(signal.code, "protocol.h3_fingerprint");
            assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
        }
        // Chrome's order on SETTINGS read but empty: no GREASE setting.
        let bare = H3Print {
            settings: Some(vec![]),
            pseudo: "m,a,s,p".into(),
        };
        assert_eq!(h3_mismatch(CHROME, &bare).map(|f| f.0), Some(25));

        // Not judged: before the oldest measured build, other families, every
        // iOS browser, Android WebView, a non-browser UA, an unread order.
        for ua in [
            CHROME_119,
            FIREFOX,
            SAFARI,
            IPHONE_CHROME,
            WEBVIEW,
            "curl/8.14.1",
        ] {
            assert_eq!(h3_mismatch(ua, &print("curl8.14")), None, "{ua}");
        }
        let unread = H3Print {
            pseudo: String::new(),
            ..print("curl8.14")
        };
        assert_eq!(h3_mismatch(CHROME, &unread), None);

        // Joined after a stronger TLS part, the code follows the h3 part, as
        // the HTTP/2 one does.
        let joined = format!(
            "Browser UA but TLS ClientHello has no GREASE (non-browser TLS stack / spoofed UA); {}",
            h3_mismatch(CHROME, &print("curl8.14")).unwrap().1
        );
        assert_eq!(
            crate::bot_score::detection_signal(&joined).code,
            "protocol.h3_fingerprint"
        );
    }

    #[test]
    fn real_tls_capture_matches_the_chromium_reference() {
        // The headless shell's hello (the Chrome tests/browser drives).
        let hex = include_str!("../tests/fixtures/chrome155_client_hello.hex").trim();
        let ch = crate::tls_fp::parse_client_hello(&hex::decode(hex).unwrap()).unwrap();
        let (ja4, _) = crate::tls_fp::ja4(&ch);
        assert_eq!(ja4, "t13d1516h2_8daaf6152771_806a8c22fdea");
        assert_eq!(
            ja4_mismatch(
                CHROME,
                &ja4,
                non_chromium_suites(ch.ciphers.clone()),
                Some(ch.marks()),
                true
            ),
            None
        );
    }

    #[test]
    fn captured_hellos_parse_to_their_pinned_ja4() {
        for h in captured::HELLOS {
            // One record holding the whole hello, as the sniffer hands it over.
            let bytes = h.bytes();
            let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
            assert_eq!(5 + record_len, bytes.len(), "{}", h.name);
            assert_eq!(crate::tls_fp::ja4(&h.parse()).0, h.ja4, "{}", h.name);
        }
    }

    #[test]
    fn captured_browser_hellos_are_clean_under_their_own_ua() {
        for h in captured::HELLOS {
            let Some(family) = h.family else { continue };
            let ch = h.parse();
            assert_eq!(ua_family(h.ua), Some(family), "{}", h.name);
            // Every other browser was captured on Linux, so its own UA says so;
            // Safari's hellos come from Apple devices.
            assert_eq!(
                h.ua.contains("X11; Linux x86_64"),
                family != Family::WebKit,
                "{}",
                h.name
            );
            assert_eq!(ch.semantic_issues, 0, "{}", h.name);
            // TLS 1.3, unless a pref capped it.
            assert_eq!(
                h.ja4.starts_with("t13"),
                h.name != "firefox158_tls12",
                "{}",
                h.name
            );
            assert_eq!(
                ja4_mismatch(
                    h.ua,
                    h.ja4,
                    non_chromium_suites(ch.ciphers.clone()),
                    Some(ch.marks()),
                    true
                ),
                None,
                "{}",
                h.name
            );
            // NSS sends neither GREASE nor ALPS; every Chromium build both;
            // WebKit GREASE only.
            assert_eq!(ch.has_grease, family != Family::Firefox, "{}", h.name);
            assert_eq!(ch.alps, family == Family::Chromium, "{}", h.name);
            // record_size_limit: in every captured Firefox/Tor hello, in no
            // captured Chromium or Safari one. GnuTLS (WebKitGTK) sends it
            // too, so it is never a Firefox marker under a WebKit UA.
            let rsl = ch.marks() & crate::tls_fp::MARK_RECORD_SIZE_LIMIT != 0;
            assert_eq!(rsl, family == Family::Firefox, "{}", h.name);
        }
    }

    #[test]
    fn suite_set_cannot_tell_firefox_158_from_chromium() {
        // Known false negatives: Firefox 158 and curl_cffi's chrome target send
        // Chromium's 15 suites, and Firefox's TLS 1.2 cap and hardened profile
        // a subset, so the suite set passes them under a Chrome UA (NSS's
        // missing GREASE is `tls_penalty`'s).
        let chromium_suites = [
            "firefox158",
            "firefox158_resumed",
            "firefox158_rfp",
            "firefox158_tls12",
            "firefox158_hardened_h1",
            "chrome155",
            "chrome155_full",
            "chrome155_full_resumed",
            "chrome155_full_blacklist",
            "edge156",
            "brave198",
            "curlcffi0163_chrome150",
            "curlcffi0163_chrome131",
        ];
        let other_suites = [
            "seamonkey25324",
            "wget125",
            "firefox153esr",
            "firefox140esr",
            "firefox128esr",
            "firefox115esr",
            "torbrowser15",
            "curl814",
            "python313",
            "node2220",
            "go124",
            "curlcffi0163_firefox147",
            "safari154_macos",
            "safari184_ios",
            "safari264_macos",
            "safari264_ios",
            "safari270_ios",
            "safari270_ios_ws",
            "webkit_ios18_ws",
        ];
        // Under a Chrome UA with h2 offered first, so only the suites count.
        let judged = |name| {
            let h = captured::get(name);
            let ja4 = format!("t13d0000h2_{}", h.ja4.split_once('_').unwrap().1);
            ja4_mismatch(CHROME, &ja4, non_chromium(name), None, true)
        };
        for name in chromium_suites {
            assert_eq!(judged(name), None, "{name}");
        }
        for name in other_suites {
            assert!(judged(name).is_some(), "{name}");
        }
        // Every fixture is on one side or the other.
        assert_eq!(
            chromium_suites.len() + other_suites.len(),
            captured::HELLOS.len()
        );
        let mut firefox158 = suites("firefox158");
        let mut chrome155 = suites("chrome155");
        firefox158.sort_unstable();
        chrome155.sort_unstable();
        assert_eq!(firefox158, chrome155);
    }

    #[test]
    fn impersonators_and_tor_are_pinned() {
        let ja4 = |name| captured::get(name).ja4;
        assert_eq!(ja4("curlcffi0163_chrome150"), ja4("edge156"));
        assert_eq!(ja4("curlcffi0163_firefox147"), ja4("firefox140esr"));
        // Tor Browser 15 is not its ESR 140 base: it drops session_ticket and
        // psk_key_exchange_modes.
        assert_ne!(ja4("torbrowser15"), ja4("firefox140esr"));
        let tor = captured::get("torbrowser15").parse();
        assert!(!tor.extensions.contains(&0x0023));
        assert!(tor.psk_modes.is_empty());
        let resumed = captured::get("firefox158_resumed").parse();
        assert!(resumed.has_psk);
        assert_eq!(resumed.semantic_issues, 0);
    }

    const FIREFOX_158: &str =
        "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0";

    /// `ja4_mismatch` on a fixture under `ua`, with the marks the parser reads
    /// from it.
    fn judged(name: &str, ua: &str) -> Option<(u32, String)> {
        let h = captured::get(name);
        let ch = h.parse();
        let outside = non_chromium_suites(ch.ciphers.clone());
        ja4_mismatch(ua, h.ja4, outside, Some(ch.marks()), true)
    }

    #[test]
    fn firefox_family_hellos_pass_under_their_own_ua() {
        use crate::tls_fp::MARK_RECORD_SIZE_LIMIT;
        let seamonkey_strict =
            "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
        for name in [
            "firefox158",
            "firefox158_rfp",
            "firefox158_resumed",
            "firefox158_tls12",
            "firefox158_hardened_h1",
            "firefox153esr",
            "firefox140esr",
            "firefox128esr",
            "firefox115esr",
            "torbrowser15",
            "seamonkey25324",
        ] {
            let h = captured::get(name);
            let marks = h.parse().marks();
            assert_ne!(marks & MARK_RECORD_SIZE_LIMIT, 0, "{name}");
            assert!(!crate::tls_fp::has_alps(marks), "{name}");
            for ua in [h.ua, FIREFOX_158, FIREFOX, seamonkey_strict] {
                assert!(gecko_current(ua), "{ua}");
                assert_eq!(judged(name, ua), None, "{name} {ua}");
            }
        }
    }

    #[test]
    fn chromium_hellos_under_a_firefox_ua_carry_alps() {
        for name in [
            "chrome155",
            "chrome155_full",
            "chrome155_full_resumed",
            "edge156",
            "brave198",
            "curlcffi0163_chrome150",
            "curlcffi0163_chrome131",
        ] {
            let (points, reason) = judged(name, FIREFOX_158).expect(name);
            assert_eq!(points, 30, "{name}");
            assert!(
                reason.starts_with("TLS ClientHello is not Firefox's"),
                "{reason}"
            );
            assert!(reason.contains("ALPS"), "{reason}");
            assert_eq!(
                crate::bot_score::detection_signal(&reason).code,
                "protocol.tls_fingerprint"
            );
        }
    }

    #[test]
    fn script_hellos_under_a_firefox_ua_lack_record_size_limit() {
        for name in ["curl814", "python313", "node2220", "go124"] {
            let (points, reason) = judged(name, FIREFOX_158).expect(name);
            assert_eq!(points, 30, "{name}");
            assert!(reason.contains("record_size_limit"), "{reason}");
            assert!(!reason.contains("ALPS"), "{reason}");
            assert_eq!(
                crate::bot_score::detection_signal(&reason).code,
                "protocol.tls_fingerprint"
            );
        }
        // Known false negatives: GnuTLS (wget) sends record_size_limit and no
        // ALPS, and curl_cffi's firefox target copies NSS's whole hello.
        for name in ["wget125", "curlcffi0163_firefox147"] {
            assert_eq!(judged(name, FIREFOX_158), None, "{name}");
        }
    }

    #[test]
    fn firefox_rule_gates() {
        let chrome = captured::get("chrome155");
        let alps = Some(chrome.parse().marks());
        assert!(ja4_mismatch(FIREFOX_158, chrome.ja4, false, alps, true).is_some());
        // No exact hello of this connection: nothing to judge.
        assert_eq!(
            ja4_mismatch(FIREFOX_158, chrome.ja4, false, None, true),
            None
        );
        // QUIC hellos are not judged here.
        assert_eq!(
            ja4_mismatch(FIREFOX_158, "q13d0311h3_55b375c5d22e_x", false, alps, true),
            None
        );
        for ua in [
            // Older than the oldest ESR captured.
            "Mozilla/5.0 (X11; Linux x86_64; rv:91.0) Gecko/20100101 Firefox/91.0",
            // Pale Moon and Basilisk: Goanna on UXP's own NSS build.
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:102.0) Gecko/20100101 Goanna/6.7 Firefox/102.0 PaleMoon/33.5.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Goanna/6.7 Firefox/115.0 PaleMoon/33.5.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0 PaleMoon/33.5.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Goanna/6.7 Firefox/115.0 Basilisk/20250101",
            // Servo's default UA: rustls sends no record_size_limit.
            "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Servo/0.1 Firefox/153.0",
            // No Gecko/ token.
            "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Firefox/158.0",
            // Firefox on iOS is WebKit.
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/158.0 Mobile/15E148 Safari/605.1.15",
        ] {
            assert!(
                !gecko_current(ua) || ua_family(ua) != Some(Family::Firefox),
                "{ua}"
            );
            assert_eq!(
                ja4_mismatch(ua, chrome.ja4, false, alps, true),
                None,
                "{ua}"
            );
            assert_eq!(judged("curl814", ua), None, "{ua}");
        }
    }

    const SAFARI_26: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
    const IPHONE_26: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1";
    const IPHONE_EDGE: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/140.0.3485.94 Mobile/15E148 Safari/605.1.15";
    const SAFARI_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";

    #[test]
    fn real_safari_captures_match_the_webkit_reference() {
        let iphone_154 = "Mozilla/5.0 (iPhone; CPU iPhone OS 15_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.4 Mobile/15E148 Safari/604.1";
        for (name, ja4, judged_ua) in [
            (
                "safari154_macos",
                "t13d2014h2_a09f3c656075_14788d8d241b",
                iphone_154,
            ),
            (
                "safari184_ios",
                "t13d2014h2_a09f3c656075_e42f34c56612",
                captured::get("safari184_ios").ua,
            ),
            (
                "safari264_macos",
                SAFARI_JA4,
                captured::get("safari264_macos").ua,
            ),
            (
                "safari264_ios",
                SAFARI_JA4,
                captured::get("safari264_ios").ua,
            ),
        ] {
            let ch = captured::get(name).parse();
            // Every Safari from 13 to 26.4 sends signature algorithm 0x0805
            // twice: a repeat in a list, not a duplicate extension.
            let rsa_pss = ch.sig_algs.iter().filter(|&&s| s == 0x0805).count();
            assert_eq!(rsa_pss, 2, "{name}");
            assert_eq!(ch.semantic_issues, 0, "{name}");
            assert!(ch.has_grease, "{name}");
            assert_eq!(crate::tls_fp::ja4(&ch).0, ja4, "{name}");
            assert!(safari_judged(judged_ua), "{name}");
            assert_eq!(
                ja4_mismatch(
                    judged_ua,
                    ja4,
                    non_chromium_suites(ch.ciphers.clone()),
                    Some(ch.marks()),
                    true
                ),
                None,
                "{name}"
            );
            // 3DES in every one: no cipher rule may flag it under Safari.
            for suite in [0x000a, 0xc008, 0xc012] {
                assert!(ch.ciphers.contains(&suite), "{name} {suite:#06x}");
            }
        }
    }

    #[test]
    fn safari_ua_shape_and_range() {
        let mac = |v: &str| {
            format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Safari/605.1.15"
            )
        };
        let iphone = |v: &str| {
            format!(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Mobile/15E148 Safari/604.1"
            )
        };
        let ipad = "Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1";
        assert_eq!(safari_version(SAFARI_26), Some((26, 0)));
        assert_eq!(safari_version(&mac("26")), Some((26, 0)));
        assert_eq!(safari_version(&iphone("18.6.2")), Some((18, 6)));
        for judged in [
            SAFARI_26,
            IPHONE_26,
            ipad,
            iphone("15.4").as_str(),
            mac("17.0").as_str(),
            iphone("27.0").as_str(),
            mac("27.0").as_str(),
        ] {
            assert!(safari_judged(judged), "{judged}");
        }
        for not_judged in [
            mac("28.0"),
            iphone("28.0"),
            mac("16.6"),
            mac("15.4"),
            iphone("15.3"),
            IPHONE_CHROME.into(),
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15".into(),
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) GSA/380.0.0 Mobile/15E148 Safari/604.1".into(),
            IPHONE_EDGE.into(),
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1 Ddg/18.6".into(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)".into(),
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15".into(),
            "Mozilla/5.0 (Linux; Android 15; Pixel 9 Build/AP3A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/155.0.0.0 Mobile Safari/537.36".into(),
            CHROME.into(),
        ] {
            assert!(!safari_judged(&not_judged), "{not_judged}");
        }
    }

    #[test]
    fn ja4_cipher_set_must_be_webkits_under_a_safari_ua() {
        for foreign in [
            "t13d1516h2_8daaf6152771_806a8c22fdea", // Chrome 155
            "t13d3013h2_1d37bd780c83_8537cf56674e", // curl
        ] {
            for ua in [SAFARI_26, IPHONE_26] {
                let (points, reason) = ja4_mismatch(ua, foreign, true, None, true).unwrap();
                assert_eq!(points, 30);
                assert!(
                    reason.starts_with("TLS ClientHello is not WebKit's")
                        && reason.ends_with("cipher set of another TLS stack"),
                    "{reason}"
                );
                assert_eq!(
                    crate::bot_score::detection_signal(&reason).code,
                    "protocol.tls_fingerprint"
                );
            }
        }
        assert_eq!(ja4_mismatch(SAFARI_26, SAFARI_JA4, true, None, true), None);
        // Its ALPN is never judged: http/1.1 alone is its WebSocket hello and
        // its hello to a host it stopped speaking h2 with, and no ALPN at all
        // proves nothing the cipher hash does not.
        for alpn in ["h1", "00"] {
            let ja4 = format!("t13d2013{alpn}_a09f3c656075_7f0f34a4126d");
            for own in [true, false] {
                assert_eq!(ja4_mismatch(SAFARI_26, &ja4, true, None, own), None);
            }
        }
        // A page load's /ws hello with another cipher set: its own reason.
        let (points, reason) = ja4_mismatch(
            IPHONE_26,
            "t13d1517h1_8daaf6152771_2295c334e001",
            false,
            None,
            false,
        )
        .unwrap();
        assert_eq!(points, 30);
        assert!(
            reason.starts_with(
                "TLS ClientHello on this page's WebSocket connections is not WebKit's"
            ),
            "{reason}"
        );
        assert_eq!(
            crate::bot_score::detection_signal(&reason).code,
            "protocol.tls_fingerprint"
        );
        // QUIC is not judged here.
        assert_eq!(
            ja4_mismatch(SAFARI_26, "q13d0310h3_55b375c5d22e_x", true, None, true),
            None
        );
        // Other iOS browsers and out-of-range Safari are not judged at all.
        for ua in [IPHONE_CHROME, IPHONE_EDGE] {
            assert_eq!(
                ja4_mismatch(ua, "t13d3013h2_1d37bd780c83_x", true, Some(0), true),
                None,
                "{ua}"
            );
        }
        // The WebKit set under a Chromium UA is another stack.
        let (_, reason) = ja4_mismatch(
            CHROME,
            SAFARI_JA4,
            non_chromium("safari264_macos"),
            None,
            true,
        )
        .unwrap();
        assert!(
            reason.starts_with("TLS ClientHello is not Chromium's"),
            "{reason}"
        );
    }

    #[test]
    fn safari_27_and_its_websocket_hellos_are_webkits_on_either_connection() {
        // Safari 27.0's page and WebSocket hellos, and an iOS 18 WebKit app's
        // WebSocket one.
        for (name, alpns) in [
            ("safari270_ios", &["h2", "http/1.1"][..]),
            ("safari270_ios_ws", &["http/1.1"][..]),
            ("webkit_ios18_ws", &["http/1.1"][..]),
        ] {
            let h = captured::get(name);
            let ch = h.parse();
            assert_eq!(ch.alpns, alpns, "{name}");
            assert!(ch.has_grease && !ch.alps, "{name}");
            assert_eq!(ch.semantic_issues, 0, "{name}");
            assert!(
                h.ja4.starts_with("t13") && webkit_cipher_hash(h.ja4),
                "{name}"
            );
            for suite in [0x000a, 0xc008, 0xc012] {
                assert!(ch.ciphers.contains(&suite), "{name} {suite:#06x}");
            }
            let outside = non_chromium_suites(ch.ciphers.clone());
            let marks = Some(ch.marks());
            // The WebSocket hello as a connection's own: Safari sends it for
            // `/me` to a host it stopped speaking h2 with, so only the cipher
            // hash is judged.
            for ua in [h.ua, IPHONE_26, SAFARI_26] {
                for own in [true, false] {
                    assert_eq!(
                        ja4_mismatch(ua, h.ja4, outside, marks, own),
                        None,
                        "{name} {ua} {own}"
                    );
                }
            }
        }
        // 27.0's page hello is 26.4's JA4, and its WebSocket hello differs
        // from it in the ALPN alone.
        let page = captured::get("safari270_ios");
        let ws = captured::get("safari270_ios_ws");
        assert_eq!(page.ja4, SAFARI_JA4);
        assert_eq!(page.ja4.replacen("h2", "h1", 1), ws.ja4);
        assert_eq!(page.parse().ciphers, ws.parse().ciphers);
        assert_eq!(page.parse().extensions, ws.parse().extensions);
        // 27 is a judged Safari; 28 is not.
        assert!(safari_judged(captured::IPHONE_SAFARI_27));
        assert!(!safari_judged(
            &captured::IPHONE_SAFARI_27.replace("Version/27.0", "Version/28.0")
        ));
    }

    const IPHONE_18: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1";

    #[test]
    fn safaris_quic_hello_carries_grease_in_a_fixed_order() {
        use crate::quic_hello::tests::tapped;
        let ids = |name: &str| {
            let tps = crate::quic_fp::tests::fixture_tps(name);
            let (mut pos, mut ids) = (0, Vec::new());
            while pos < tps.len() {
                ids.push(crate::quic_fp::read_varint(&tps, &mut pos).unwrap());
                let len = crate::quic_fp::read_varint(&tps, &mut pos).unwrap();
                pos += len as usize;
            }
            ids.sort_unstable();
            ids
        };
        // Safari 27.0 and an iOS 18 WebKit app: one JA4q, GREASE, Apple's
        // extension order, no GREASE parameter and no version list, and
        // parameter sets that differ.
        for name in ["safari270_ios", "webkit_ios18"] {
            let hello = tapped(name);
            assert_eq!(hello.ja4q, "q13d0311h3_55b375c5d22e_f2a83c8e78ae", "{name}");
            assert!(hello.tls_grease, "{name}");
            assert!(!hello.extensions_ascending, "{name}");
            assert_eq!(hello.tps.as_ref().unwrap().summary(), "g0v0r0", "{name}");
            assert_eq!(hello.semantic_issues, 0, "{name}");
            for ua in [captured::IPHONE_SAFARI_27, IPHONE_26, IPHONE_18] {
                assert_eq!(webkit_quic_mismatch(ua, hello.tls_grease), None, "{name}");
                assert_eq!(quic_hello_mismatch(ua, hello.extensions_ascending), None);
                assert_eq!(quic_mismatch(ua, hello.version, hello.tps.as_ref()), None);
            }
        }
        assert_eq!(
            ids("safari270_ios"),
            [0x1, 0x4, 0x5, 0x6, 0x7, 0x9, 0xe, 0xf, 0xff08_0808]
        );
        assert_eq!(
            ids("webkit_ios18"),
            [0x4, 0x5, 0x6, 0x7, 0x9, 0xe, 0xf, 0xff08_0808]
        );
        let order = |name| {
            let hello = crate::quic_hello::tests::fixture_hello(name);
            crate::tls_fp::parse_handshake_clienthello(&hello)
                .unwrap()
                .extensions
        };
        assert_eq!(order("safari270_ios"), order("webkit_ios18"));

        // curl_cffi 0.16.3's Safari target over HTTP/3: the same JA4q and
        // extension order, but no GREASE anywhere, and a version list.
        let cffi = tapped("curlcffi0163_safari260ios");
        assert_eq!(cffi.ja4q, tapped("safari270_ios").ja4q);
        assert_eq!(order("curlcffi0163_safari260ios"), order("safari270_ios"));
        assert_eq!(cffi.tps.as_ref().unwrap().summary(), "g0v1r0");
        // No other QUIC stack captured greases its TLS hello.
        for name in crate::quic_fp::tests::CHROME_HELLOS.into_iter().chain([
            "firefox158",
            "curl8.14_openssl3.5",
            "quic-go0.54",
            "quinn0.11",
            "curlcffi0163_chrome150",
            "curlcffi0163_safari260ios",
        ]) {
            let hello = tapped(name);
            assert!(!hello.tls_grease, "{name}");
            for ua in [captured::IPHONE_SAFARI_27, IPHONE_26, IPHONE_18] {
                let (points, reason) = webkit_quic_mismatch(ua, hello.tls_grease).unwrap();
                assert_eq!(points, 30);
                assert!(
                    reason.starts_with("QUIC ClientHello is not WebKit's"),
                    "{reason}"
                );
                let signal = crate::bot_score::detection_signal(&reason);
                assert_eq!(signal.code, "protocol.quic_fingerprint");
                assert_eq!(signal.axis, crate::bot_score::Axis::Automation);
            }
        }
        // Only an iOS Safari 18-27 UA: macOS Safari's QUIC and `/ws` hellos,
        // older and newer Safaris and other iOS browsers were not captured.
        // The `/ws` hello is judged under the same gate (`bot_score`).
        let mac_27 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15";
        let ipad_27 = "Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1";
        for ua in [ipad_27, captured::IPHONE_SAFARI_27, IPHONE_26, IPHONE_18] {
            assert!(webkit_quic_mismatch(ua, false).is_some(), "{ua}");
            assert!(safari_h3_judged(ua), "{ua}");
        }
        for ua in [
            mac_27,
            SAFARI_26,
            IPHONE_18.replace("Version/18.6", "Version/17.6").as_str(),
            captured::IPHONE_SAFARI_27
                .replace("Version/27.0", "Version/28.0")
                .as_str(),
            IPHONE_CHROME,
            IPHONE_EDGE,
            CHROME,
            FIREFOX,
        ] {
            assert_eq!(webkit_quic_mismatch(ua, false), None, "{ua}");
            assert!(!safari_h3_judged(ua), "{ua}");
        }
    }

    async fn loopback_accept(listener: &tokio::net::TcpListener) -> tokio::net::TcpStream {
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(tokio::net::TcpStream::connect(addr));
        let (stream, _) = listener.accept().await.unwrap();
        client.await.unwrap().unwrap();
        stream
    }

    #[tokio::test]
    async fn a_clean_accept_has_no_synack_retransmit() {
        use axum_server::accept::{Accept, DefaultAcceptor};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = loopback_accept(&listener).await;
        assert!(!synack_retransmitted(&stream));
        let fp = Arc::new(crate::p0f_fp::P0fFp::detached(90));
        let gate = KarnGate::new(DefaultAcceptor, fp);
        let (stream, ()) = gate.accept(stream, ()).await.unwrap();
        assert!(stream.peer_addr().is_ok());
    }

    /// The kernel counter behind the gate: SYN-ACKs dropped for 0.5 s in a
    /// private network namespace (this test thread's own, so the host's network
    /// and firewall are untouched). Needs root and iptables: `cargo test
    /// resent_synack -- --ignored`.
    #[tokio::test]
    #[ignore = "needs root and iptables (private network namespace)"]
    async fn a_resent_synack_is_seen_at_accept() {
        // SAFETY: plain syscall; CLONE_NEWNET moves only this thread, and the
        // current-thread runtime keeps the sockets below on it.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        let run = |args: &[&str]| {
            let status = std::process::Command::new(args[0])
                .args(&args[1..])
                .status();
            assert!(status.unwrap().success(), "{args:?}");
        };
        run(&["ip", "link", "set", "lo", "up"]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(!synack_retransmitted(&loopback_accept(&listener).await));

        let port = listener.local_addr().unwrap().port();
        let drop_synacks =
            format!("OUTPUT -p tcp --sport {port} --tcp-flags SYN,ACK SYN,ACK -j DROP");
        let rule = |op: &str| {
            let mut args = vec!["iptables", op];
            args.extend(drop_synacks.split(' '));
            run(&args)
        };
        rule("-A");
        let addr = listener.local_addr().unwrap();
        let started = std::time::Instant::now();
        let client = tokio::spawn(tokio::net::TcpStream::connect(addr));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        rule("-D");
        let (stream, _) = listener.accept().await.unwrap();
        client.await.unwrap().unwrap();
        assert!(started.elapsed() >= std::time::Duration::from_millis(900));
        assert!(synack_retransmitted(&stream));
    }

    #[test]
    fn legacy_suites_are_judged_under_current_firefox_and_apple_webkit() {
        use crate::tls_fp::{LEGACY_ANON, LEGACY_RC4};
        const T: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";
        let firefox = |major: u32| {
            format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{major}.0) Gecko/20100101 Firefox/{major}.0"
            )
        };
        let mac = |v: &str| {
            format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Safari/605.1.15"
            )
        };
        let ios_chrome = |os: &str| {
            format!(
                "Mozilla/5.0 (iPhone; CPU iPhone OS {os} like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1"
            )
        };
        let ipad = "Mozilla/5.0 (iPad; CPU OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1";
        for ua in [
            firefox(128),
            firefox(100),
            mac("18.0"),
            mac("16.6"),
            SAFARI_26.into(),
            IPHONE_26.into(),
            ios_chrome("17_4"),
            ipad.into(),
        ] {
            let (points, reason) = legacy_suites(&ua, T, LEGACY_RC4, true).expect(&ua);
            assert_eq!(points, 25, "{ua}");
            assert!(
                reason.starts_with(
                    "TLS ClientHello offers cipher suites no current browser sends (RC4)"
                ),
                "{reason}"
            );
        }
        // Firefox needs `expected_h3` (a UA naming a bot does not have it).
        assert_eq!(legacy_suites(&firefox(128), T, LEGACY_RC4, false), None);
        for (ua, expected_h3) in [
            (firefox(43), true),
            (firefox(99), true),
            // Pale Moon: UXP's own NSS build.
            ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Goanna/6.7 Firefox/115.0 PaleMoon/33.5.0".into(), true),
            ("Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/x".into(), true),
            (mac("15.2"), false),
            (mac("x"), false),
            (ios_chrome("15_2"), false),
            // No iOS version: an iOS 1 shape, a bare " OS " at the end.
            ("Mozilla/5.0 (iPhone; U; CPU like Mac OS X; en) AppleWebKit/420+ (KHTML, like Gecko) Version/3.0 Mobile/1A543a Safari/419.3".into(), false),
            ("Mozilla/5.0 (iPhone; CPU iPhone OS 17".into(), false),
            // Other WebKit ports.
            ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15".into(), false),
            ("Mozilla/5.0 (PlayStation; PlayStation 5/2.26) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0 Safari/605.1.15".into(), false),
            ("Mozilla/5.0 (Linux; U; Android 4.4.2; en-us) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 Mobile Safari/534.30".into(), false),
            // Chromium and tools.
            (CHROME.into(), true),
            ("Mozilla/5.0 (Linux; Android 13; CUBOT KINGKONG 9; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/138.0.7204.179 Mobile Safari/537.36".into(), false),
            ("curl/8.14.1".into(), false),
        ] {
            assert_eq!(legacy_suites(&ua, T, 0x1f, expected_h3), None, "{ua}");
        }
        // QUIC hellos, and a hello without any of the classes.
        assert_eq!(
            legacy_suites(&firefox(128), "q13d0311h3_55b375c5d22e_x", LEGACY_RC4, true),
            None
        );
        assert_eq!(legacy_suites(SAFARI_26, T, 0, false), None);
        let (_, reason) = legacy_suites(SAFARI_26, T, LEGACY_RC4 | LEGACY_ANON, false).unwrap();
        assert!(reason.contains("(RC4, anonymous)"), "{reason}");
    }

    #[test]
    fn every_legacy_reason_is_a_tls_fingerprint_finding() {
        for mask in 1..=0x1f {
            let (_, reason) = legacy_suites(SAFARI_26, "t13d", mask, false).unwrap();
            assert_eq!(
                crate::bot_score::detection_signal(&reason).code,
                "protocol.tls_fingerprint",
                "{reason}"
            );
            let collapsed = format!(
                "Intercepting proxy between the browser and us: the page rendered normally, but the network stack is not the browser's ({reason})"
            );
            assert_eq!(
                crate::bot_score::detection_signal(&collapsed).code,
                "network.interception"
            );
        }
    }

    #[test]
    fn webkit_cipher_hash_reads_the_second_ja4_part() {
        // Safari 15.4 on macOS; Chrome 155; Firefox 158.
        assert!(webkit_cipher_hash("t13d2014h2_a09f3c656075_14788d8d241b"));
        assert!(!webkit_cipher_hash("t13d1516h2_8daaf6152771_806a8c22fdea"));
        assert!(!webkit_cipher_hash("t13d1517h2_8daaf6152771_3cbfd9057e0d"));
        // Only the cipher part counts; a malformed JA4 is none.
        assert!(!webkit_cipher_hash("t13d2014h2_14788d8d241b_a09f3c656075"));
        assert!(!webkit_cipher_hash("a09f3c656075"));
        assert!(!webkit_cipher_hash(""));
        for hello in captured::HELLOS {
            assert_eq!(
                webkit_cipher_hash(hello.ja4),
                hello.family == Some(Family::WebKit) && hello.ja4.starts_with("t13"),
                "{}",
                hello.name
            );
        }
    }

    /// What a connection's earlier requests leave for the next one: its page's
    /// token, and whether anything but that page and navigations to `/me` came.
    #[test]
    fn a_connection_notes_its_page_and_anything_else() {
        let req = |method: http::Method, path: &str, headers: &[(&str, &str)]| {
            let mut b = http::Request::builder()
                .method(method)
                .uri(format!("https://bot.pwn-all.com{path}"));
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            b.body(()).unwrap()
        };
        let nav = [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ];
        let get = |path: &str| req(http::Method::GET, path, &nav);
        // What the last request found; the page's handler names its token.
        let last = |reqs: Vec<http::Request<()>>| {
            let conn = ConnRequests::default();
            let mut earlier = EarlierRequests::default();
            for r in &reqs {
                earlier = conn.note(r);
                if matches!(r.uri().path(), "/" | "/index.html") {
                    conn.served_page("t0k");
                }
            }
            (earlier.page().map(str::to_owned), earlier.other())
        };
        let page = Some("t0k".to_owned());
        // curl_cffi: the page, then /me twice; over HTTP/3 the page may be
        // `/index.html`.
        assert_eq!(
            last(vec![get("/?utm=x"), get("/me"), get("/me")]),
            (page.clone(), false)
        );
        assert_eq!(
            last(vec![get("/index.html"), get("/me")]),
            (page.clone(), false)
        );
        // A rendering browser: a decoy (or script, font, /ws, the probe's
        // fetch or report) on the connection.
        for between in [
            req(
                http::Method::GET,
                "/h/t0k/1.bmp",
                &[("sec-fetch-mode", "no-cors")],
            ),
            req(http::Method::GET, "/me", &[("sec-fetch-mode", "cors")]),
            req(http::Method::POST, "/me", &nav),
            get("/docs/api"),
        ] {
            assert_eq!(
                last(vec![get("/"), between, get("/me")]),
                (page.clone(), true)
            );
        }
        // A prefetch or a HEAD is something else too: Chrome's omnibox may
        // prefetch `/` alone.
        let prefetch = [("sec-fetch-mode", "navigate"), ("sec-purpose", "prefetch")];
        for first in [
            req(http::Method::GET, "/", &prefetch),
            req(http::Method::HEAD, "/", &nav),
        ] {
            assert_eq!(last(vec![first, get("/me")]).1, true);
        }
        let prefetched_me = req(http::Method::GET, "/me", &prefetch);
        assert_eq!(last(vec![get("/"), prefetched_me, get("/me")]).1, true);
        // A connection with no page served.
        assert_eq!(last(vec![get("/me")]), (None, false));
    }

    /// Every request through `WithPrefix` carries what its connection asked
    /// for before it, and the connection's record for its page's handler.
    /// Each request through a clone, as axum_server's `TowerToHyperService`
    /// calls it.
    #[tokio::test]
    async fn each_request_carries_its_connection_s_earlier_requests() {
        use tower::ServiceExt;
        let inner = tower::service_fn(|req: http::Request<()>| async move {
            if let Some(conn) = req.extensions().get::<ConnRequests>() {
                conn.served_page("t0k");
            }
            Ok::<_, std::convert::Infallible>(req.extensions().get::<EarlierRequests>().cloned())
        });
        let conn = WithPrefix {
            inner,
            prefix: ConnPrefix::default(),
            server_name: TlsServerName(None),
            requests: ConnRequests::default(),
        };
        let get = |path: &str| {
            http::Request::get(format!("https://bot.pwn-all.com{path}"))
                .header("sec-fetch-mode", "navigate")
                .body(())
                .unwrap()
        };
        let mut seen = Vec::new();
        for path in ["/", "/me"] {
            let earlier = conn.clone().oneshot(get(path)).await.unwrap();
            seen.push(earlier.map(|e| (e.page().map(str::to_owned), e.other())));
        }
        assert_eq!(
            seen,
            [Some((None, false)), Some((Some("t0k".into()), false))]
        );
    }
}
