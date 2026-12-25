//! Passive TLS ClientHello fingerprint (JA4) parsed from the cleartext
//! ClientHello bytes.
//!
//! The TLS ClientHello is sent in the clear (even under TLS 1.3, where only
//! ServerHello-onward is encrypted), so the TLS listener reads it as it arrives
//! ([`crate::hello_tap`]; QUIC's from its Initials, [`crate::quic_fp`]) and
//! derives a **JA4** fingerprint — a network-path-independent, JS-independent
//! signature of the client's TLS stack (FoxIO JA4 spec).
//!
//! JA4 sorts the cipher-suite and extension lists before hashing, which defeats
//! Chrome's 2023 ClientHello extension-order randomization that broke JA3, and
//! strips GREASE values. The presence of GREASE is a tell for Chromium only:
//! every captured Chromium build (Chrome, Edge, Brave) injects GREASE
//! cipher/extension values, while Firefox 115-158 and Tor Browser 15 (NSS)
//! send none, and neither do naive scrapers (Go `net/http`, python-requests,
//! plain libcurl builds). Captures: `tests/fixtures/README.md`.
//!
//! ## Limitation
//! The parser needs the whole handshake message and fails open (no JA4) on a
//! truncated one rather than mis-parse it. A large ClientHello (modern Chrome
//! with the X25519MLKEM768 post-quantum key share is ~1800 bytes) spans two
//! segments on a 1500-MTU path, and a client may split it over TLS records. The
//! TCP segments are not this module's: `hello_tap` reads the hello from the
//! listener's socket, after the kernel dropped decoys and put the segments in
//! order. [`HelloStream`] joins the TLS records, taking exactly what the rustls
//! 0.23 server takes before the hello (up to four leading warning alerts,
//! record versions `0x03xx`, `0x0002` and DTLS's, records of 1-18,431 bytes, a
//! hello up to 64 KiB), so a client cannot finish a handshake and hide its JA4.
//! What rustls refuses gives no JA4, and no handshake either.
//! `parse_client_hello` is [`HelloStream`] over one complete buffer.

use sha2::{Digest, Sha256};

/// GREASE reserved values (RFC 8701). Stripped from JA4 per spec; their presence
/// is recorded separately as a browser-authenticity tell.
const GREASE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

#[inline]
fn is_grease(v: u16) -> bool {
    GREASE.contains(&v)
}

/// Parsed, GREASE-filtered view of a ClientHello sufficient to compute JA4.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ClientHello {
    /// "13" | "12" | "11" | "10" | "s3" | "s2" | "00".
    pub tls_version: &'static str,
    /// server_name (SNI) extension present.
    pub sni: bool,
    /// Cipher suites in wire order, GREASE removed.
    pub ciphers: Vec<u16>,
    /// Extension types in wire order, GREASE removed.
    pub extensions: Vec<u16>,
    /// signature_algorithms (ext 0x000d) in wire order, GREASE removed.
    pub sig_algs: Vec<u16>,
    /// First ALPN protocol string, if any (e.g. "h2", "http/1.1").
    pub alpn_first: Option<String>,
    /// The ALPN offer in wire order, up to [`MAX_ALPNS`] entries, then only
    /// the first `h2` and the first `h3*` it had not kept yet. Needed for
    /// protocol-semantic checks; the first value alone is insufficient when
    /// h2/http1 or multiple h3 versions are offered.
    pub alpns: Vec<String>,
    pub supported_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub psk_modes: Vec<u8>,
    pub has_psk: bool,
    pub cert_compression: bool,
    /// compress_certificate (0x001b) algorithms as `MARK_CC_*` bits; a body
    /// that does not parse sets `MARK_CC_OTHER` and keeps the hello.
    pub cert_compression_algs: u8,
    pub ech: bool,
    /// application_settings (ALPS) under either codepoint; unscored.
    pub alps: bool,
    pub session_id_len: u8,
    pub hello_len: usize,
    /// Bitset of syntactically parseable but TLS-semantic violations.
    pub semantic_issues: u8,
    /// Any GREASE value was present in cipher suites, extension types,
    /// supported_versions, supported_groups or key_share — the hallmark of a
    /// modern mainstream browser TLS stack. signature_algorithms has its own
    /// flag, `sig_alg_grease`.
    pub has_grease: bool,
    /// A GREASE value in signature_algorithms; unscored. Chrome 155, Edge 156
    /// and Brave send one; curl_cffi 0.16.3's chrome target does not.
    pub sig_alg_grease: bool,
    /// The QUIC transport parameters (ext 0x0039) as sent, when at most 4 KiB.
    pub quic_tp: Option<Vec<u8>>,
    /// The same under the draft codepoint 0xffa5, which QUIC drafts 29-32 use.
    pub quic_tp_draft: Option<Vec<u8>>,
}

pub const ISSUE_DUPLICATE_EXTENSION: u8 = 1 << 0;
pub const ISSUE_PSK_NOT_LAST: u8 = 1 << 1;
pub const ISSUE_PSK_WITHOUT_MODES: u8 = 1 << 2;
/// A key share for a group not listed in supported_groups, or two shares for
/// one group (RFC 8446 4.2.8). The duplicate half never reaches a scored
/// request: rustls aborts that handshake (`OfferedDuplicateKeyShares`).
pub const ISSUE_KEY_SHARE_INVALID: u8 = 1 << 3;
/// supported_versions present but naming no real version (empty or GREASE
/// only): no handshake can be agreed from it.
pub const ISSUE_NO_REAL_VERSION: u8 = 1 << 4;
/// Key shares out of supported_groups order (RFC 8446 4.2.8, RFC 9846 4.3.8:
/// "MUST appear in the same order").
pub const ISSUE_KEY_SHARE_ORDER: u8 = 1 << 5;
/// A key share of the wrong size for its fixed-size group. rustls already
/// rejects a malformed share for the group it selects, so this bit only sees
/// shares the server did not use.
pub const ISSUE_KEY_SHARE_LENGTH: u8 = 1 << 6;
/// The bits a TLS-inspecting intermediary in front of a real browser can
/// produce: scored as a transport-stack part (`bot_score::key_share_penalty`),
/// never by `tls_semantic_penalty` or v21.
pub const STACK_ISSUES: u8 = ISSUE_KEY_SHARE_ORDER | ISSUE_KEY_SHARE_LENGTH;

/// The fixed size of a group's client key share, for the groups browsers or
/// their impersonators send. FFDHE is left out (public values are often sent
/// unpadded), and so are 0x0200-0x0202, which pre-0.9 oqs-provider used for
/// FrodoKEM.
fn fixed_share_len(group: u16) -> Option<usize> {
    match group {
        0x001d => Some(32),  // x25519
        0x0017 => Some(65),  // secp256r1, uncompressed point
        0x0018 => Some(97),  // secp384r1
        0x0019 => Some(133), // secp521r1
        0x001e => Some(56),  // x448
        // Hybrids: the ECDH share plus an ML-KEM encapsulation key (1184 bytes
        // for ML-KEM-768, 1568 for ML-KEM-1024). 0x6399 is
        // X25519Kyber768Draft00.
        0x11ec | 0x6399 => Some(1216), // x25519 + ML-KEM-768
        0x11eb => Some(1249),          // secp256r1 + ML-KEM-768
        0x11ed => Some(1665),          // secp384r1 + ML-KEM-1024
        _ => None,
    }
}

// Extension markers of one ClientHello (`ClientHello::marks`). Only
// `stack_fp::ja4_mismatch` scores them, under a current Firefox UA, and
// `stack_fp::quic_alps_mismatch` ALPS over QUIC, under a Chromium UA:
// - ALPS (application_settings) is the Chromium net stack's, and impersonators
//   copy it; NSS never sends it. Over TCP its absence is never evidence: the
//   AlpsForHttp2 Finch holdback, http/1.1-only offers (Chrome's WebSockets)
//   and cores before ~Chromium 91 send none. quiche asks for it on every
//   HTTP/3 connection, with no switch. Chromium moved from 0x4469 to 0x44cd
//   (TCP and QUIC by 142).
// - record_size_limit is NSS's, GnuTLS's (WebKitGTK, wget) or an
//   impersonator's: not a Firefox marker on its own, but NSS always sends it,
//   so its absence says "not NSS".
// - delegated_credentials and the cert-compression bits are for display.
pub const MARK_ALPS_OLD: u8 = 1 << 0;
pub const MARK_ALPS_NEW: u8 = 1 << 1;
pub const MARK_RECORD_SIZE_LIMIT: u8 = 1 << 2;
pub const MARK_DELEGATED_CREDENTIALS: u8 = 1 << 3;
pub const MARK_CC_ZLIB: u8 = 1 << 4;
pub const MARK_CC_BROTLI: u8 = 1 << 5;
pub const MARK_CC_ZSTD: u8 = 1 << 6;
/// Any other algorithm, or a compress_certificate body that does not parse.
pub const MARK_CC_OTHER: u8 = 1 << 7;

const MARK_NAMES: [&str; 8] = [
    "alps_old",
    "alps_new",
    "record_size_limit",
    "delegated_credentials",
    "cc_zlib",
    "cc_brotli",
    "cc_zstd",
    "cc_other",
];

/// Either ALPS codepoint.
pub fn has_alps(marks: u8) -> bool {
    marks & (MARK_ALPS_OLD | MARK_ALPS_NEW) != 0
}

/// The names of the set bits, lowest first.
pub fn mark_names(marks: u8) -> Vec<&'static str> {
    MARK_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| marks & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

// Cipher-suite classes no current browser offers (`legacy_class`). These are
// IANA protocol constants, not a reputation list: RFC 7465 forbids offering
// RC4, RFC 9325 negotiating NULL or export suites, RFC 5246 A.5 anonymous ones
// unless the application asks. 0x0060-0x0066 are IANA-reserved for OpenSSL's
// EXPORT1024 and DHE-DSS-RC4 suites. 3DES is left out on purpose: Safari and
// every iOS browser offer 0x000a, 0xc008 and 0xc012. IDEA is not covered.
pub const LEGACY_RC4: u8 = 1 << 0;
pub const LEGACY_NULL: u8 = 1 << 1;
pub const LEGACY_EXPORT: u8 = 1 << 2;
pub const LEGACY_ANON: u8 = 1 << 3;
pub const LEGACY_DES: u8 = 1 << 4;

const LEGACY_NAMES: [&str; 5] = ["RC4", "NULL", "export", "anonymous", "single DES"];

/// The `LEGACY_*` classes of one cipher suite. A suite can be in several
/// (0x0017 is anonymous export RC4), so each class is its own test.
pub const fn legacy_class(c: u16) -> u8 {
    let mut class = 0;
    if matches!(
        c,
        0x0003..=0x0005
            | 0x0017
            | 0x0018
            | 0x0020
            | 0x0024
            | 0x0028
            | 0x002b
            | 0x0060
            | 0x0064..=0x0066
            | 0x008a
            | 0x008e
            | 0x0092
            | 0xc002
            | 0xc007
            | 0xc00c
            | 0xc011
            | 0xc016
            | 0xc033
    ) {
        class |= LEGACY_RC4;
    }
    if matches!(
        c,
        0x0000..=0x0002
            | 0x002c..=0x002e
            | 0x003b
            | 0x00b0
            | 0x00b1
            | 0x00b4
            | 0x00b5
            | 0x00b8
            | 0x00b9
            | 0xc001
            | 0xc006
            | 0xc00b
            | 0xc010
            | 0xc015
            | 0xc039..=0xc03b
            | 0xc0b4
            | 0xc0b5
    ) {
        class |= LEGACY_NULL;
    }
    if matches!(
        c,
        0x0003
            | 0x0006
            | 0x0008
            | 0x000b
            | 0x000e
            | 0x0011
            | 0x0014
            | 0x0017
            | 0x0019
            | 0x0026..=0x002b
            | 0x0060..=0x0065
    ) {
        class |= LEGACY_EXPORT;
    }
    if matches!(
        c,
        0x0017..=0x001b
            | 0x0034
            | 0x003a
            | 0x0046
            | 0x006c
            | 0x006d
            | 0x0089
            | 0x009b
            | 0x00a6
            | 0x00a7
            | 0x00bf
            | 0x00c5
            | 0xc015..=0xc019
            | 0xc046
            | 0xc047
            | 0xc05a
            | 0xc05b
            | 0xc084
            | 0xc085
    ) {
        class |= LEGACY_ANON;
    }
    if matches!(
        c,
        0x0009 | 0x000c | 0x000f | 0x0012 | 0x0015 | 0x001a | 0x001e | 0x0022 | 0x0062 | 0x0063
    ) {
        class |= LEGACY_DES;
    }
    class
}

/// The `LEGACY_*` classes a hello's cipher suites fall in.
pub fn legacy_classes(suites: &[u16]) -> u8 {
    suites.iter().fold(0, |m, &c| m | legacy_class(c))
}

/// The names of the set `LEGACY_*` bits, lowest first.
pub fn legacy_names(mask: u8) -> Vec<&'static str> {
    LEGACY_NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| mask & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

/// `record` (one whole ClientHello record) with `suites` put in front of its
/// cipher list, the list and handshake lengths rewritten, in records of at
/// most 16 KiB.
#[cfg(test)]
pub(crate) fn with_ciphers_prepended(record: &[u8], suites: &[u16]) -> Vec<u8> {
    let at = 4 + 2 + 32;
    let hs = &record[5..];
    let list_at = at + 1 + hs[at] as usize;
    let old = u16::from_be_bytes([hs[list_at], hs[list_at + 1]]) as usize;
    let added: Vec<u8> = suites.iter().flat_map(|s| s.to_be_bytes()).collect();
    let mut out = hs[..list_at].to_vec();
    out.extend_from_slice(&((old + added.len()) as u16).to_be_bytes());
    out.extend_from_slice(&added);
    out.extend_from_slice(&hs[list_at + 2..]);
    let len = out.len();
    out[1..4].copy_from_slice(&((len - 4) as u32).to_be_bytes()[1..]);
    out.chunks(16_384)
        .flat_map(|body| [&record[..3], &(body.len() as u16).to_be_bytes(), body].concat())
        .collect()
}

impl ClientHello {
    /// The `MARK_*` bits of this hello. Never part of JA4.
    pub fn marks(&self) -> u8 {
        [
            (0x4469, MARK_ALPS_OLD),
            (0x44cd, MARK_ALPS_NEW),
            (0x001c, MARK_RECORD_SIZE_LIMIT),
            (0x0022, MARK_DELEGATED_CREDENTIALS),
        ]
        .iter()
        .filter(|(ext, _)| self.extensions.contains(ext))
        .fold(self.cert_compression_algs, |m, (_, bit)| m | bit)
    }

    /// The extensions (GREASE removed) come in strictly ascending codepoint
    /// order: a fixed template. Chromium (BoringSSL) permutes them on every
    /// connection, over TCP and QUIC, and BoringSSL's unpermuted table order
    /// is not ascending either (ALPN 0x0010 before signature_algorithms
    /// 0x000d, key_share 0x0033 before supported_versions 0x002b). One
    /// trailing pre_shared_key (0x0029) is set aside: RFC 8446 4.2.11 puts it
    /// last, so a sorting template that resumes has to as well. Strict, so a
    /// duplicate never counts. Never part of JA4.
    pub fn extensions_ascending(&self) -> bool {
        let ext = match self.extensions.split_last() {
            Some((&0x0029, rest)) => rest,
            _ => &self.extensions[..],
        };
        ext.len() >= SORTED_EXTENSIONS_MIN && ext.windows(2).all(|w| w[0] < w[1])
    }
}

/// The fewest extensions [`ClientHello::extensions_ascending`] judges: a
/// uniformly permuted list of n is ascending with probability 1/n!, at most
/// 2.5e-8 from 11. Chrome 113 (before ECH GREASE) sent 10 over QUIC, as may a
/// Chrome with ECH turned off by policy; such a hello is not judged.
pub const SORTED_EXTENSIONS_MIN: usize = 11;

/// compress_certificate (RFC 8879): `algorithms<2..2^8-2>`, u16 each.
fn cert_compression_marks(eb: &[u8]) -> u8 {
    let Some((&len, list)) = eb.split_first() else {
        return MARK_CC_OTHER;
    };
    if len == 0 || len % 2 != 0 || len as usize != list.len() {
        return MARK_CC_OTHER;
    }
    list.chunks_exact(2)
        .map(|alg| match u16::from_be_bytes([alg[0], alg[1]]) {
            1 => MARK_CC_ZLIB,
            2 => MARK_CC_BROTLI,
            3 => MARK_CC_ZSTD,
            _ => MARK_CC_OTHER,
        })
        .fold(0, |m, bit| m | bit)
}

#[inline]
fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(((*b.get(o)? as u16) << 8) | *b.get(o + 1)? as u16)
}

fn map_version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}

/// ALPN entries a hello keeps in full. Browsers offer one to three; a 64 KiB
/// hello can carry 32,000, each kept for the sniffer TTL and copied into
/// every verdict.
pub const MAX_ALPNS: usize = 8;

/// Largest TLS record body rustls 0.23 reads: 2^14 + 2048 − 1 (its
/// `MAX_PAYLOAD` is exclusive).
const MAX_RECORD: usize = 18_431;
/// Largest handshake message rustls joins (its `MAX_HANDSHAKE_SIZE`).
const MAX_HANDSHAKE: usize = 0xffff;
/// Warning alerts rustls lets pass before it ends the connection.
const MAX_ALERTS: u8 = 4;
/// rustls holds at most 0xffff bytes of a handshake message's records
/// (headers included) while it joins them: its deframer buffer refuses the
/// next read once full, so a hello whose last record ends later never
/// completes.
const MAX_WIRE: usize = 0xffff;

/// Record versions rustls accepts: `0x03xx` and the other versions it names
/// (SSL 2, DTLS 1.0/1.2/1.3).
fn record_version_ok(v: u16) -> bool {
    v >> 8 == 0x03 || matches!(v, 0x0002 | 0xfeff | 0xfefd | 0xfefc)
}

/// What a [`HelloStream`] has made of a connection's first bytes.
#[derive(Debug)]
pub enum StreamHello {
    NeedMore,
    /// The ClientHello, joined from `records` handshake records after
    /// `alerts` warning alerts.
    Done {
        hello: Box<ClientHello>,
        records: u32,
        alerts: u8,
    },
    /// The first record is neither a handshake nor an alert: plain HTTP, a
    /// scanner, an SSLv2-format hello. rustls refuses it.
    NotTls,
    /// Records rustls refuses before or inside the hello, a first handshake
    /// message that is not a ClientHello, or one that does not parse.
    Malformed,
}

/// A client's first TLS bytes, joined into its ClientHello as rustls 0.23's
/// server joins them: each record is checked and consumed once, as it
/// completes. Only the record being read and the hello so far are held.
#[derive(Default)]
pub struct HelloStream {
    /// Bytes of the record not yet complete.
    pending: Vec<u8>,
    /// The handshake records' bodies so far.
    hs: Vec<u8>,
    records: u32,
    alerts: u8,
    /// Bytes of the handshake records consumed, headers included.
    wire: usize,
}

impl HelloStream {
    /// Feed the next bytes the client sent. Anything but `NeedMore` is final;
    /// bytes after the hello are not read.
    pub fn feed(&mut self, bytes: &[u8]) -> StreamHello {
        self.pending.extend_from_slice(bytes);
        let mut at = 0;
        let out = loop {
            let Some(head) = self.pending.get(at..at + 5) else {
                break None;
            };
            let (typ, len) = (head[0], usize::from(u16::from_be_bytes([head[3], head[4]])));
            let first = self.records == 0 && self.alerts == 0;
            if first && typ != 0x16 && typ != 0x15 {
                break Some(StreamHello::NotTls);
            }
            // rustls reads a 2-byte alert from one record, and takes alerts
            // only before the hello: between its records they interleave.
            let alert = typ == 0x15 && self.records == 0 && len == 2;
            if !record_version_ok(u16::from_be_bytes([head[1], head[2]]))
                || !(1..=MAX_RECORD).contains(&len)
                || !(alert || typ == 0x16)
            {
                break Some(StreamHello::Malformed);
            }
            let Some(body) = self.pending.get(at + 5..at + 5 + len) else {
                break None;
            };
            at += 5 + len;
            if alert {
                // Level 1 is a warning; a fatal alert or an unknown level
                // ends the connection.
                if body[0] != 1 || self.alerts == MAX_ALERTS {
                    break Some(StreamHello::Malformed);
                }
                self.alerts += 1;
                continue;
            }
            self.hs.extend_from_slice(body);
            self.records += 1;
            self.wire += 5 + len;
            // Per record, so a flight read in one piece is refused as rustls
            // refuses it in its 4 KiB reads.
            if self.wire > MAX_WIRE || self.hs[0] != 0x01 {
                break Some(StreamHello::Malformed);
            }
            let Some(n) = self.hs.get(1..4) else {
                continue;
            };
            let need = usize::from(n[0]) << 16 | usize::from(n[1]) << 8 | usize::from(n[2]);
            if need > MAX_HANDSHAKE {
                break Some(StreamHello::Malformed);
            }
            if self.hs.len() >= 4 + need {
                self.hs.truncate(4 + need);
                break Some(match parse_handshake_clienthello(&self.hs) {
                    Some(hello) => StreamHello::Done {
                        hello: Box::new(hello),
                        records: self.records,
                        alerts: self.alerts,
                    },
                    None => StreamHello::Malformed,
                });
            }
        };
        self.pending.drain(..at);
        match out {
            Some(out) => out,
            None if self.records > 0 && self.wire + self.pending.len() > MAX_WIRE => {
                StreamHello::Malformed
            }
            None => StreamHello::NeedMore,
        }
    }
}

/// Parse a client's first TLS bytes, record header first, as the fixtures
/// hold them: [`HelloStream`] over one complete buffer. `None` unless they
/// carry a whole ClientHello rustls would take. Never panics: every field
/// access is bounds-checked.
#[cfg(test)]
pub fn parse_client_hello(p: &[u8]) -> Option<ClientHello> {
    match HelloStream::default().feed(p) {
        StreamHello::Done { hello, .. } => Some(*hello),
        _ => None,
    }
}

/// Parse a bare TLS **handshake** ClientHello message (`msg_type 0x01 | len(3) |
/// body`), i.e. without the TLS record layer. This is the form QUIC carries in
/// its CRYPTO frames, so the QUIC JA4q path ([`crate::quic_fp`]) feeds the
/// reassembled handshake here directly, and so does [`HelloStream`] with the
/// bodies of the records it joined for the TCP listener's tap
/// ([`crate::hello_tap`]). Returns `None` on any malformed input.
pub fn parse_handshake_clienthello(hs: &[u8]) -> Option<ClientHello> {
    // Handshake header: msg_type(0x01 ClientHello) | length(3).
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    let body = hs.get(4..4 + hs_len)?;

    let mut o = 0usize;
    let legacy_ver = be16(body, o)?;
    o += 2;
    o += 32; // random
    let sid_len = *body.get(o)? as usize;
    o += 1;
    body.get(o..o + sid_len)?;
    o += sid_len;

    let cs_len = be16(body, o)? as usize;
    if cs_len < 2 || cs_len % 2 != 0 {
        return None;
    }
    o += 2;
    let cs = body.get(o..o + cs_len)?;
    o += cs_len;

    let mut has_grease = false;
    let mut ciphers = Vec::new();
    let mut i = 0;
    while i + 2 <= cs.len() {
        let c = ((cs[i] as u16) << 8) | cs[i + 1] as u16;
        if is_grease(c) {
            has_grease = true;
        } else {
            ciphers.push(c);
        }
        i += 2;
    }

    let comp_len = *body.get(o)? as usize;
    o += 1;
    let compression = body.get(o..o + comp_len)?;
    if compression.is_empty() {
        return None;
    }
    o += comp_len;

    let mut extensions = Vec::new();
    let mut sig_algs = Vec::new();
    let mut sig_alg_grease = false;
    let mut sni = false;
    let mut alpn_first = None;
    let mut alpns: Vec<String> = Vec::new();
    let mut sup_vers: Vec<u16> = Vec::new();
    let mut sup_vers_present = false;
    let mut supported_groups = Vec::new();
    let mut key_shares: Vec<(u16, usize)> = Vec::new();
    let mut psk_modes = Vec::new();
    let mut has_psk = false;
    let mut cert_compression = false;
    let mut cert_compression_algs = 0u8;
    let mut ech = false;
    let mut alps = false;
    let mut quic_tp = None;
    let mut quic_tp_draft = None;
    let mut semantic_issues = 0u8;
    let mut seen_exts = std::collections::HashSet::new();

    // The extensions block is optional in the wire format (SSLv3 / bare TLS1.0)
    // but every browser sends it.
    if o + 2 <= body.len() {
        let ext_total = be16(body, o)? as usize;
        o += 2;
        let ext_end = o.checked_add(ext_total)?;
        if ext_end != body.len() {
            return None;
        }
        while o + 4 <= ext_end {
            let et = ((body[o] as u16) << 8) | body[o + 1] as u16;
            let el = ((body[o + 2] as usize) << 8) | body[o + 3] as usize;
            o += 4;
            let eb = body.get(o..o.checked_add(el)?)?;
            o += el;
            if is_grease(et) {
                has_grease = true;
                continue;
            }
            if !seen_exts.insert(et) {
                semantic_issues |= ISSUE_DUPLICATE_EXTENSION;
            }
            extensions.push(et);
            match et {
                0x0000 => sni = true,
                0x0010 => {
                    // ALPN: protocol_list_len(2) | (str_len(1) | str)...
                    let list_len = be16(eb, 0)? as usize;
                    if list_len + 2 != eb.len() {
                        return None;
                    }
                    let mut j = 2;
                    while j < eb.len() {
                        let len = *eb.get(j)? as usize;
                        j += 1;
                        if len == 0 {
                            return None;
                        }
                        let raw = eb.get(j..j + len)?;
                        if alpn_first.is_none() {
                            alpn_first = Some(String::from_utf8_lossy(raw).into_owned());
                        }
                        // Past the cap, what the scorers ask of the offer:
                        // whether h2 or an h3 is in it.
                        if alpns.len() < MAX_ALPNS
                            || raw == b"h2" && !alpns.iter().any(|p| p == "h2")
                            || raw.starts_with(b"h3") && !alpns.iter().any(|p| p.starts_with("h3"))
                        {
                            alpns.push(String::from_utf8_lossy(raw).into_owned());
                        }
                        j += len;
                    }
                }
                0x000d => {
                    // signature_algorithms: list_len(2) | u16 algs...
                    // GREASE is dropped as everywhere in JA4 (Chrome's is random
                    // per connection) but kept apart from `has_grease`, which the
                    // no-GREASE rule reads.
                    if eb.len() >= 2 {
                        let sl = ((eb[0] as usize) << 8) | eb[1] as usize;
                        let end = (2 + sl).min(eb.len());
                        let mut j = 2;
                        while j + 2 <= end {
                            let v = ((eb[j] as u16) << 8) | eb[j + 1] as u16;
                            if is_grease(v) {
                                sig_alg_grease = true;
                            } else {
                                sig_algs.push(v);
                            }
                            j += 2;
                        }
                    }
                }
                0x002b => {
                    sup_vers_present = true;
                    // supported_versions: list_len(1) | u16 versions...
                    if !eb.is_empty() {
                        let ll = eb[0] as usize;
                        let end = (1 + ll).min(eb.len());
                        let mut j = 1;
                        while j + 2 <= end {
                            let v = ((eb[j] as u16) << 8) | eb[j + 1] as u16;
                            if is_grease(v) {
                                has_grease = true;
                            } else {
                                sup_vers.push(v);
                            }
                            j += 2;
                        }
                    }
                }
                0x000a => {
                    let len = be16(eb, 0)? as usize;
                    if len + 2 != eb.len() || len % 2 != 0 {
                        return None;
                    }
                    for pair in eb[2..].chunks_exact(2) {
                        let group = u16::from_be_bytes([pair[0], pair[1]]);
                        if is_grease(group) {
                            has_grease = true;
                        } else {
                            supported_groups.push(group);
                        }
                    }
                }
                0x0033 => {
                    let list_len = be16(eb, 0)? as usize;
                    if list_len + 2 != eb.len() {
                        return None;
                    }
                    let mut j = 2;
                    while j < eb.len() {
                        let group = be16(eb, j)?;
                        let len = be16(eb, j + 2)? as usize;
                        j += 4;
                        eb.get(j..j + len)?;
                        j += len;
                        if is_grease(group) {
                            has_grease = true;
                        } else {
                            key_shares.push((group, len));
                        }
                    }
                }
                0x002d => {
                    let len = *eb.first()? as usize;
                    if len + 1 != eb.len() {
                        return None;
                    }
                    psk_modes.extend_from_slice(&eb[1..]);
                }
                0x0029 => {
                    has_psk = true;
                    if o != ext_end {
                        semantic_issues |= ISSUE_PSK_NOT_LAST;
                    }
                }
                0x001b => {
                    cert_compression = true;
                    cert_compression_algs |= cert_compression_marks(eb);
                }
                0xfe0d => ech = true,
                // ALPS: the draft codepoint, and Chromium's current one.
                0x4469 | 0x44cd => alps = true,
                0x0039 => quic_tp = (eb.len() <= 4096).then(|| eb.to_vec()),
                0xffa5 => quic_tp_draft = (eb.len() <= 4096).then(|| eb.to_vec()),
                _ => {}
            }
        }
        if o != ext_end {
            return None;
        }
    }

    if has_psk && psk_modes.is_empty() {
        semantic_issues |= ISSUE_PSK_WITHOUT_MODES;
    }
    let key_share_groups: Vec<u16> = key_shares.iter().map(|&(g, _)| g).collect();
    // Each group's first place in supported_groups, found once: a 64 KiB
    // hello can carry 16,000 groups and 8,000 shares.
    let mut offered = std::collections::HashMap::with_capacity(supported_groups.len());
    for (at, group) in supported_groups.iter().enumerate() {
        offered.entry(*group).or_insert(at);
    }
    let mut shared = std::collections::HashSet::new();
    if key_share_groups
        .iter()
        .any(|g| !offered.contains_key(g) || !shared.insert(*g))
    {
        semantic_issues |= ISSUE_KEY_SHARE_INVALID;
    }
    // Unoffered and repeated groups are INVALID's alone: only each group's
    // first share is placed.
    let mut placed = std::collections::HashSet::new();
    let positions: Vec<usize> = key_share_groups
        .iter()
        .filter(|g| placed.insert(**g))
        .filter_map(|g| offered.get(g).copied())
        .collect();
    if positions.windows(2).any(|w| w[0] > w[1]) {
        semantic_issues |= ISSUE_KEY_SHARE_ORDER;
    }
    if key_shares
        .iter()
        .any(|&(g, len)| fixed_share_len(g).is_some_and(|n| n != len))
    {
        semantic_issues |= ISSUE_KEY_SHARE_LENGTH;
    }

    // With supported_versions present, legacy_version is frozen at TLS 1.2 and
    // means nothing; a list without a real version is reported as unknown
    // ("00") rather than as TLS 1.2.
    let ver_num = if sup_vers_present {
        if sup_vers.is_empty() {
            semantic_issues |= ISSUE_NO_REAL_VERSION;
        }
        sup_vers.iter().copied().max().unwrap_or(0)
    } else {
        legacy_ver
    };
    Some(ClientHello {
        tls_version: map_version(ver_num),
        sni,
        ciphers,
        extensions,
        sig_algs,
        alpn_first,
        alpns,
        supported_groups,
        key_share_groups,
        psk_modes,
        has_psk,
        cert_compression,
        cert_compression_algs,
        ech,
        alps,
        session_id_len: sid_len as u8,
        hello_len: hs_len + 4,
        semantic_issues,
        has_grease,
        sig_alg_grease,
        quic_tp,
        quic_tp_draft,
    })
}

#[inline]
fn sha12(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(&h.finalize()[..6]) // first 12 hex chars
}

/// The longest `ja4_r` kept. A browser's is about 220 bytes, Node 22's 450,
/// and one listing all 356 cipher suites IANA names beside 60 extensions and
/// 50 signature algorithms about 2.3 KB; a 64 KiB hello's can reach 160 KB,
/// kept for the sniffer TTL and copied into every verdict. The JA4 hashes
/// always cover the whole hello.
pub const MAX_JA4_R: usize = 4096;

/// `items` as `ja4_r` lists them: four hex digits each, comma-separated.
fn hex_list(items: &[u16]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(5 * items.len());
    for (i, v) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{v:04x}");
    }
    out
}

/// Compute the JA4 fingerprint and its raw (pre-hash) form `ja4_r` for a TLS
/// ClientHello carried over **TCP** (`t` transport prefix).
pub fn ja4(ch: &ClientHello) -> (String, Option<String>) {
    ja4_proto(ch, 't')
}

/// Compute JA4 + `ja4_r` with an explicit transport prefix: `'t'` for TLS-over-TCP,
/// `'q'` for QUIC (JA4q). Identical algorithm otherwise. `ja4_r` is `None`
/// when longer than [`MAX_JA4_R`].
///
/// JA4 = `{p}{ver}{d|i}{nciphers}{nexts}{alpn}_{sha12(sorted ciphers)}_{sha12(sorted exts sans SNI/ALPN [_ sigalgs])}`.
pub fn ja4_proto(ch: &ClientHello, proto: char) -> (String, Option<String>) {
    let nc = ch.ciphers.len().min(99);
    let ne = ch.extensions.len().min(99);
    let sd = if ch.sni { 'd' } else { 'i' };
    let alpn = match &ch.alpn_first {
        Some(s) if !s.is_empty() => {
            // JA4 spec: first+last byte of the ALPN value; if either is non-ASCII
            // (e.g. from_utf8_lossy replacement bytes), use the hex of first+last.
            let b = s.as_bytes();
            let (f, l) = (b[0], b[b.len() - 1]);
            if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
                format!("{}{}", f as char, l as char)
            } else {
                format!("{:x}{:x}", f >> 4, l & 0x0f)
            }
        }
        _ => "00".to_string(),
    };
    let ja4_a = format!(
        "{}{}{}{:02}{:02}{}",
        proto, ch.tls_version, sd, nc, ne, alpn
    );

    let mut ciph = ch.ciphers.clone();
    ciph.sort_unstable();
    let cb = hex_list(&ciph);
    let ja4_b = if ciph.is_empty() {
        "000000000000".to_string()
    } else {
        sha12(&cb)
    };

    let mut exts: Vec<u16> = ch
        .extensions
        .iter()
        .copied()
        .filter(|&e| e != 0x0000 && e != 0x0010) // JA4 excludes SNI + ALPN from the ext hash
        .collect();
    exts.sort_unstable();
    let es = hex_list(&exts);
    let sg = hex_list(&ch.sig_algs);
    let cin = if sg.is_empty() {
        es.clone()
    } else {
        format!("{es}_{sg}")
    };
    let ja4_c = if cin.is_empty() {
        "000000000000".to_string()
    } else {
        sha12(&cin)
    };

    let ja4 = format!("{ja4_a}_{ja4_b}_{ja4_c}");
    let ja4_r = (ja4_a.len() + cb.len() + cin.len() + 2 <= MAX_JA4_R)
        .then(|| format!("{ja4_a}_{cb}_{cin}"));
    (ja4, ja4_r)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real ClientHellos captured on the wire (curl 8.14), with JA4 values
    // computed by an independent stdlib reference implementation.
    const CURL_TLS13: &str = "16030106220100061e0303bc190eabbfb7ad550c0aebde4f94fbf783bebcc5fad439603dd177f6c02630df2030cd794f338714284f9d9bbd85873b7161ed1a86dcd3194403c98470be3346ea003c130213031301c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f01000599ff0100010000000014001200000f626f742e70776e2d616c6c2e636f6d000b000403000102000a0012001011ec001d0017001e00180019010001010010000e000c02683208687474702f312e31001600000017000000310000000d0036003409050906090404030503060308070808081a081b081c0809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003304ea04e811ec04c004a21a7a0716eb284a98864356009ffa3b399c588e6f58ce6ca94760baab7afccd763401e8e6696c3ab565394f0b36a439036f8b9741af14910d607287234d22d9b2ac706c59614e7e6a9d0d4782c9247966e797be5243c9aa4610295bfd8667225ac6f64277fe61354696b7020186c717b6577ac3efab9f68a16757fb3828a724168149c66cb11583c6554b7bc9bc8b09d04c64460363d50d3f9540345c7123faac6aa346b5960f10391cc6b6745dd6081274156b91ce0703bab9c2cd830078ffc4a5864c734482b95089a342e586178594d050bffe49a8e958b590d77ca9fcc1c00c8018053ff4171b97297f13558afe36b704003c3f73b21301ca55d4b945c0139fea5e3629996a743fdb1b56db8129a40cbfd5b6175ec29006737a65619885d6278c4b212aa5225d2caf99f6c74f66c726f72e125665633c849aa95cf668cddde7abb29571103578ff5825d9f7a85ed5c287e2378d1582f5093bde9ca117095a27609e27ca24e67b246acb6bf36714b1871a7993667fe83f0ccb2db979cb0e23551ff17855178a57436fc9a03d3428b236d954ddf14d308103920189c7765cb5838a60a60d7c9b382cd925b67a8507a85077d00467e91b04ca6f938354493703ad8829bfb76d522146a9712321f47156da3b9cf0038a29808a9bc2f5b9b96a142947ec622b871f21786d1199b18ec74d4b44533ea12dbf884fe1864eb6dc9e675a6533c87ceb4694e7b83dd5f30b26b8597ccb6896838ba035444892851ecc9d333471ad1c7e24626955713d570949ba09c2e11a85f64a916673a28d2b7dd3e87d5adcade897b9abf2be0d305a62eb068e31a7e311732abbc98e653cf4202d2e4a95df290fca017369555e7749a015d1056c3310e55bac8ff7c681b67fa5e593adb7b024548e2e59618c1899e1c45b0a6448284068d837a77a933648e6747d36be0d58b21068735da96a377991f5f65e1bc88ae3fb969a972a7fb4773a96bd2897933db08012d9295ad1b47720cf3874235b5c63cd04b7c731a5552906b200a801629131d7a2cb12835c093941073d66e40ebbc626434bbfa63496e5ea40a7468b3770a83145cbff050844f66dc27301ac6c2af0408264e73e320b9d8b0aaa1ef83b7a56c4202343faa89f90fc7cfa8916b3c490d5f20eddfc13e4e30e08128a8309a440b5898f3c48c510a18f2b7c1cfcae94a718fe519738f3791c97c31cd04c8d1946eb6b1d765563d5aa3242e67dcc53b5ef3729dd929f9fe575aaf20fc660b407a6b9ec595c1f69c8c0b36c63818a8d214aa9b656c3b916eb039d02479729c852f79299c8e9b45d294e4e17c145160ca1c7b0d9042485138ff41931a4809769db765e9100477ac4a7480aa8bb9cb36b767217428cdca6c765982b5147fc66614da19383647faf2b1170f21c618875ced060ca063a6f03316406cee6f0872cf9a1d1f65f5c12965f7c663f70a2b8373fe90b89a7b48cc3a135e2202291ac346f76af4c8822ce186673360c63cb3330869899f651b2a58a3d0c7fa53c6fb33a571b7b4ea81439f6a3379506cab3a4930cf2c1b381c0244a4d6f9782e872251f7bcac523469c04a6a296a04c199487f5290bd12c538a56c2396da91b9306abcb80e55a82ee8b98a7e10864cc987dd93eb15596eb2f05c81f6dbad3e3d3bc6fa68d8dbe26ea7123b0bea1147705c31112af9e7badbc034945f876ef2f58001d00206f8490c8d5b4355d3efd5e05ce661247e7089b4c5ae88a6f35bc781eeb0c977c001b00050400010003";
    const CURL_TLS12: &str = "16030100e0010000dc0303460d97f18eb5ca8a893189dc7b3b37c5167a5690bc7b82ffde843202cde22809000036c02cc030009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f0100007dff0100010000000014001200000f626f742e70776e2d616c6c2e636f6d000b000403000102000a000c000a001d0017001e001800190010000e000c02683208687474702f312e310016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602";
    // A TLS handshake record that is NOT a ClientHello (ClientKeyExchange +
    // ChangeCipherSpec + encrypted Finished). Must be rejected.
    const NOT_CH: &str = "1603030025100000212052c2d26f27acd97bcbae0bdf15401824efa0e8c24768dca8de5c0eda4ebede751403030001011603030028eefff1ee29a550d56931d8edb9009021d34d0393d9b9bdaf219e2abb6b3a2af6294180c991d3a0c8";

    fn ja4_of(hex_str: &str) -> String {
        let bytes = hex::decode(hex_str).unwrap();
        let ch = parse_client_hello(&bytes).expect("parse");
        ja4(&ch).0
    }

    fn extension_length_offset(record: &[u8]) -> usize {
        let mut o = 5 + 4 + 2 + 32;
        let sid = record[o] as usize;
        o += 1 + sid;
        let cs = u16::from_be_bytes([record[o], record[o + 1]]) as usize;
        o += 2 + cs;
        let comp = record[o] as usize;
        o += 1 + comp;
        o
    }

    fn append_extension(record: &mut Vec<u8>, ext: &[u8]) {
        let ext_len_at = extension_length_offset(record);
        let old_ext = u16::from_be_bytes([record[ext_len_at], record[ext_len_at + 1]]);
        let old_hs =
            ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | record[8] as usize;
        let old_rec = u16::from_be_bytes([record[3], record[4]]) as usize;
        record.extend_from_slice(ext);
        record[ext_len_at..ext_len_at + 2]
            .copy_from_slice(&(old_ext + ext.len() as u16).to_be_bytes());
        let hs = old_hs + ext.len();
        record[6] = (hs >> 16) as u8;
        record[7] = (hs >> 8) as u8;
        record[8] = hs as u8;
        record[3..5].copy_from_slice(&((old_rec + ext.len()) as u16).to_be_bytes());
    }

    #[test]
    fn ja4_tls13_matches_reference() {
        assert_eq!(ja4_of(CURL_TLS13), "t13d3013h2_1d37bd780c83_8537cf56674e");
    }

    #[test]
    fn ja4_tls12_matches_reference() {
        assert_eq!(ja4_of(CURL_TLS12), "t12d2708h2_a2460661a67a_eed5f1524d5c");
    }

    #[test]
    fn rejects_non_clienthello_record() {
        let bytes = hex::decode(NOT_CH).unwrap();
        assert!(parse_client_hello(&bytes).is_none());
    }

    #[test]
    fn truncated_clienthello_fails_open() {
        // Declared record length far exceeds the captured bytes (multi-segment).
        let bytes = hex::decode(CURL_TLS13).unwrap();
        let truncated = &bytes[..600];
        assert!(parse_client_hello(truncated).is_none());
    }

    #[test]
    fn grease_detected_when_present() {
        // curl sends no GREASE: the scraper tell the scoring layer keys on.
        let ch = parse_client_hello(&hex::decode(CURL_TLS13).unwrap()).unwrap();
        assert!(!ch.has_grease, "curl does not send GREASE");
        assert!(ch.sni);
        assert_eq!(ch.alpn_first.as_deref(), Some("h2"));
    }

    #[test]
    fn duplicate_extension_is_a_semantic_issue() {
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        // Duplicate empty encrypt_then_mac (0x0016), already present in capture.
        append_extension(&mut bytes, &[0x00, 0x16, 0x00, 0x00]);
        let ch = parse_client_hello(&bytes).expect("still structurally parseable");
        assert_ne!(ch.semantic_issues & ISSUE_DUPLICATE_EXTENSION, 0);
    }

    #[test]
    fn psk_must_be_last_and_have_exchange_modes() {
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        append_extension(&mut bytes, &[0x00, 0x29, 0x00, 0x00]);
        append_extension(&mut bytes, &[0x12, 0x34, 0x00, 0x00]);
        let ch = parse_client_hello(&bytes).expect("still structurally parseable");
        assert_ne!(ch.semantic_issues & ISSUE_PSK_NOT_LAST, 0);
        assert_ne!(ch.semantic_issues & ISSUE_PSK_WITHOUT_MODES, 0);
    }

    /// The semantic issues of curl's TLS 1.2 hello with a key_share extension
    /// of these `(group, key_len)` entries appended.
    fn with_key_shares(shares: &[(u16, usize)]) -> u8 {
        // key_share(0x0033): list_len | group | key_len | key
        let mut entries = Vec::new();
        for &(g, len) in shares {
            entries.extend_from_slice(&g.to_be_bytes());
            entries.extend_from_slice(&(len as u16).to_be_bytes());
            entries.extend_from_slice(&vec![0xaa; len]);
        }
        let mut ext = vec![0x00, 0x33];
        ext.extend_from_slice(&((entries.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        ext.extend_from_slice(&entries);
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        append_extension(&mut bytes, &ext);
        parse_client_hello(&bytes)
            .expect("still structurally parseable")
            .semantic_issues
    }

    /// A bare handshake ClientHello (TLS 1.2 legacy version, one cipher)
    /// carrying these extensions.
    fn bare_hello(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut block = Vec::new();
        for (t, data) in exts {
            block.extend_from_slice(&t.to_be_bytes());
            block.extend_from_slice(&(data.len() as u16).to_be_bytes());
            block.extend_from_slice(data);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(block.len() as u16).to_be_bytes());
        body.extend_from_slice(&block);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        hs
    }

    fn alpn_ext(protocols: &[&str]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for p in protocols {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        (0x0010, data)
    }

    #[test]
    fn an_alpn_offer_keeps_what_the_scorers_read() {
        let mut offer = vec!["http/1.1"];
        offer.extend(std::iter::repeat_n("a", 31_990));
        offer.extend(["h2", "h3-29", "h3", "h2"]);
        let hs = bare_hello(&[alpn_ext(&offer)]);
        assert!(hs.len() > 64_000, "{}", hs.len());
        let ch = parse_handshake_clienthello(&hs).expect("parses");
        let mut kept = vec!["http/1.1"];
        kept.extend(["a"; MAX_ALPNS - 1]);
        kept.extend(["h2", "h3-29"]);
        assert_eq!(ch.alpns, kept);
        assert_eq!(ch.alpn_first.as_deref(), Some("http/1.1"));
        // Thousands of distinct h3 names keep one.
        let names: Vec<String> = (0..9_000).map(|i| format!("h3{i}")).collect();
        let offer: Vec<&str> = names.iter().map(String::as_str).collect();
        let ch = parse_handshake_clienthello(&bare_hello(&[alpn_ext(&offer)])).unwrap();
        assert_eq!(ch.alpns, offer[..MAX_ALPNS]);
        // A browser's offer is kept whole.
        let ch = parse_handshake_clienthello(&bare_hello(&[alpn_ext(&["h2", "http/1.1"])]));
        assert_eq!(ch.unwrap().alpns, ["h2", "http/1.1"]);
    }

    #[test]
    fn thousands_of_groups_and_shares_keep_their_rules() {
        // supported_groups and key_share of `groups` and `shares` (empty keys).
        let issues = |groups: &[u16], shares: &[u16]| {
            let mut sg = ((2 * groups.len()) as u16).to_be_bytes().to_vec();
            sg.extend(groups.iter().flat_map(|g| g.to_be_bytes()));
            let mut ks = ((4 * shares.len()) as u16).to_be_bytes().to_vec();
            ks.extend(
                shares
                    .iter()
                    .flat_map(|g| [g.to_be_bytes(), [0, 0]].concat()),
            );
            let hs = bare_hello(&[(0x000a, sg), (0x0033, ks)]);
            parse_handshake_clienthello(&hs)
                .expect("parses")
                .semantic_issues
        };
        let groups: Vec<u16> = (0x0100..0x0100 + 15_000).collect();
        let mut shares = groups[7_000..].to_vec();
        assert_eq!(issues(&groups, &shares), 0);
        shares.swap(0, 7_999);
        assert_eq!(issues(&groups, &shares), ISSUE_KEY_SHARE_ORDER);
        shares.push(0x7fff);
        assert_eq!(
            issues(&groups, &shares),
            ISSUE_KEY_SHARE_ORDER | ISSUE_KEY_SHARE_INVALID
        );
        // A group listed twice is placed where it first appears.
        assert_eq!(
            issues(&[0x0100, 0x0101, 0x0100], &[0x0101, 0x0100]),
            ISSUE_KEY_SHARE_ORDER
        );
        assert_eq!(issues(&[0x0100, 0x0101, 0x0100], &[0x0100, 0x0101]), 0);
    }

    #[test]
    fn key_shares_must_name_offered_groups_once() {
        let base = parse_client_hello(&hex::decode(CURL_TLS12).unwrap()).unwrap();
        assert!(base.key_share_groups.is_empty() && base.semantic_issues == 0);
        assert_eq!(base.supported_groups[..2], [0x001d, 0x0017]);
        assert_eq!(with_key_shares(&[(0x001d, 32)]), 0, "offered group");
        // GREASE shares are skipped, like GREASE groups: Chrome's is 1 byte.
        assert_eq!(with_key_shares(&[(0x0a0a, 1), (0x001d, 32)]), 0);
        assert_eq!(
            with_key_shares(&[(0x1234, 32)]),
            ISSUE_KEY_SHARE_INVALID,
            "unoffered group"
        );
        assert_eq!(
            with_key_shares(&[(0x001d, 32), (0x001d, 32)]),
            ISSUE_KEY_SHARE_INVALID,
            "one group twice is not out of order"
        );
        assert_eq!(
            with_key_shares(&[(0x001d, 32), (0x0017, 65), (0x001d, 32)]),
            ISSUE_KEY_SHARE_INVALID,
            "nor when another group's share comes between"
        );
    }

    #[test]
    fn key_shares_follow_group_order_and_size() {
        assert_eq!(
            with_key_shares(&[(0x0017, 65), (0x001d, 32)]),
            ISSUE_KEY_SHARE_ORDER
        );
        assert_eq!(with_key_shares(&[(0x001d, 31)]), ISSUE_KEY_SHARE_LENGTH);
        // A compressed P-256 point: TLS 1.3 allows only the uncompressed form.
        assert_eq!(with_key_shares(&[(0x0017, 33)]), ISSUE_KEY_SHARE_LENGTH);
        assert_eq!(with_key_shares(&[(0x001d, 32), (0x0017, 65)]), 0);
        // FFDHE, old OQS FrodoKEM codepoints and unknown groups have no fixed size.
        for group in [0x0100, 0x0200, 0x1234] {
            assert_eq!(fixed_share_len(group), None, "{group:#06x}");
        }
        assert_eq!(STACK_ISSUES & ISSUE_KEY_SHARE_INVALID, 0);
    }

    #[test]
    fn browser_hellos_break_no_key_share_rule() {
        // Every pinned TCP hello (browsers, tools, impersonators), Chrome's
        // WebSocket one and curl's.
        for h in crate::stack_fp::captured::HELLOS {
            assert_eq!(h.parse().semantic_issues, 0, "{}", h.name);
        }
        let ws = parse_hex(include_str!(
            "../tests/fixtures/chrome155_ws_client_hello.hex"
        ));
        assert_eq!(ws.semantic_issues, 0);
        assert_eq!(parse_hex(CURL_TLS13).semantic_issues, 0);
        // Every captured QUIC hello: Chrome 113-155, Firefox 158, OpenSSL 3.5
        // (curl), quic-go and quinn.
        let quic = |name: &str| {
            let path = format!(
                "{}/tests/fixtures/{name}_quic_client_hello.hex",
                env!("CARGO_MANIFEST_DIR")
            );
            let hs = hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
            parse_handshake_clienthello(&hs).expect(name)
        };
        for name in crate::quic_fp::tests::CHROME_HELLOS.into_iter().chain([
            "firefox158",
            "curl8.14_openssl3.5",
            "quic-go0.54",
            "quinn0.11",
        ]) {
            assert_eq!(quic(name).semantic_issues, 0, "{name}");
        }
        // Firefox sends three shares, so its P-256 one, which the server does
        // not select, was size-checked too.
        assert_eq!(
            quic("firefox158").key_share_groups,
            [0x11ec, 0x001d, 0x0017]
        );
    }

    #[test]
    fn supported_versions_without_a_real_version_is_not_tls12() {
        let versions = |list: &[u8]| {
            let mut ext = vec![0x00, 0x2b, 0x00, (list.len() + 1) as u8, list.len() as u8];
            ext.extend_from_slice(list);
            let mut bytes = hex::decode(CURL_TLS12).unwrap();
            append_extension(&mut bytes, &ext);
            let ch = parse_client_hello(&bytes).expect("still structurally parseable");
            (
                ch.semantic_issues & ISSUE_NO_REAL_VERSION != 0,
                ja4(&ch).0[1..3].to_owned(),
            )
        };
        assert_eq!(versions(&[0x0a, 0x0a]), (true, "00".into()), "GREASE only");
        assert_eq!(versions(&[]), (true, "00".into()), "empty list");
        assert_eq!(versions(&[0x0a, 0x0a, 0x03, 0x04]), (false, "13".into()));
        // No supported_versions at all: legacy_version still decides.
        assert_eq!(ja4_of(CURL_TLS12)[1..3], *"12");
    }

    #[test]
    fn ja4_ignores_grease_signature_algorithms() {
        // Chrome 155 capture: 16 extensions, the shape the headless shell sends.
        let hex_str = include_str!("../tests/fixtures/chrome155_client_hello.hex").trim();
        let parse = |h: &str| parse_client_hello(&hex::decode(h).unwrap()).expect("parse");
        let ch = parse(hex_str);
        let (ja4_fixture, ja4_r_fixture) = ja4(&ch);
        assert_eq!(ja4_fixture, "t13d1516h2_8daaf6152771_806a8c22fdea");
        assert_eq!(ch.sig_algs[0], 0x0904);
        assert!(ch.sig_alg_grease && ch.has_grease);

        // Chrome picks a new GREASE value per connection; the JA4 must not
        // move.
        let sig_ext = "000d001a0018";
        assert_eq!(hex_str.matches(&format!("{sig_ext}9a9a")).count(), 1);
        let swapped = hex_str.replacen(&format!("{sig_ext}9a9a"), &format!("{sig_ext}1a1a"), 1);
        assert_eq!(ja4(&parse(&swapped)), (ja4_fixture, ja4_r_fixture));

        // Nothing but GREASE: no sig-alg section, and no trailing '_' in ja4_r.
        let at = hex_str.find(sig_ext).unwrap() + sig_ext.len();
        let all_grease = format!(
            "{}{}{}",
            &hex_str[..at],
            "9a9a".repeat(12),
            &hex_str[at + 48..]
        );
        let ch = parse(&all_grease);
        assert!(ch.sig_algs.is_empty() && ch.sig_alg_grease);
        let (ja4_all, ja4_r_all) = ja4(&ch);
        assert_eq!(ja4_all, "t13d1516h2_8daaf6152771_1e53c2b25e87");
        let ja4_r_all = ja4_r_all.unwrap();
        assert!(ja4_r_all.ends_with("ff01"), "{ja4_r_all}");
        let exts = ja4_r_all.rsplit('_').next().unwrap();
        assert_eq!(ja4_all.rsplit('_').next().unwrap(), sha12(exts));

        for curl in [CURL_TLS13, CURL_TLS12] {
            assert!(!parse(curl).sig_alg_grease);
        }
    }

    #[test]
    fn signature_algorithm_grease_is_stripped() {
        // Edge 156 put 0xeaea first in signature_algorithms, Brave 0x6a6a.
        let parse = |name| crate::stack_fp::captured::get(name).parse();
        let (edge, brave) = (parse("edge156"), parse("brave198"));
        assert_eq!(ja4(&edge), ja4(&brave));
        for ch in [&edge, &brave] {
            assert_eq!(ch.sig_algs[0], 0x0904);
            assert!(!ch.sig_algs.iter().any(|&v| is_grease(v)));
            assert!(ch.sig_alg_grease && ch.has_grease);
        }
    }

    #[test]
    fn alps_is_read_under_both_codepoints() {
        let base = hex::decode(CURL_TLS13).unwrap();
        assert!(!parse_client_hello(&base).unwrap().alps);
        // application_settings: list_len(2) | proto_len(1) | "h2"
        for (codepoint, mark) in [([0x44, 0xcd], MARK_ALPS_NEW), ([0x44, 0x69], MARK_ALPS_OLD)] {
            let mut bytes = base.clone();
            append_extension(
                &mut bytes,
                &[&codepoint[..], &[0, 5, 0, 3, 2, b'h', b'2']].concat(),
            );
            let ch = parse_client_hello(&bytes).unwrap();
            assert!(ch.alps, "{codepoint:02x?}");
            assert_eq!(ch.marks(), mark | MARK_CC_ZLIB | MARK_CC_ZSTD);
        }
        // On the wire: Chrome 155 sends only 0x44cd, curl_cffi's chrome131
        // target only 0x4469.
        let chrome = parse_hex(include_str!("../tests/fixtures/chrome155_client_hello.hex"));
        assert!(chrome.alps && chrome.extensions.contains(&0x44cd));
        assert!(!chrome.extensions.contains(&0x4469));
        assert_eq!(chrome.marks(), MARK_ALPS_NEW | MARK_CC_BROTLI);
        let cffi = parse_hex(include_str!(
            "../tests/fixtures/curlcffi0163_chrome131_client_hello.hex"
        ));
        assert!(cffi.alps && cffi.extensions.contains(&0x4469));
        assert!(!cffi.extensions.contains(&0x44cd));
        assert_eq!(cffi.marks(), MARK_ALPS_OLD | MARK_CC_BROTLI);
    }

    fn parse_hex(hex_str: &str) -> ClientHello {
        parse_client_hello(&hex::decode(hex_str.trim()).unwrap()).expect("parse")
    }

    #[test]
    fn captured_hellos_carry_their_stacks_extension_marks() {
        // Chrome 155's page connection: ALPS under 0x44cd, brotli.
        let chrome = parse_hex(include_str!("../tests/fixtures/chrome155_client_hello.hex"));
        assert!(chrome.alps && has_alps(chrome.marks()));
        assert_eq!(chrome.marks(), MARK_ALPS_NEW | MARK_CC_BROTLI);
        // The marks stay out of JA4.
        assert_eq!(
            ja4(&chrome),
            (
                "t13d1516h2_8daaf6152771_806a8c22fdea".to_owned(),
                Some(
                    "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,\
                     c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,\
                     44cd,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601"
                        .to_owned()
                )
            )
        );
        // Full Chrome 155's WebSocket connection offers http/1.1 only (and
        // resumes): no ALPS, so its absence is never evidence.
        let ws = parse_hex(include_str!(
            "../tests/fixtures/chrome155_ws_client_hello.hex"
        ));
        assert_eq!(ws.alpns, ["http/1.1"]);
        assert!(ws.has_psk && ws.has_grease && !ws.alps);
        assert_eq!(ws.marks(), MARK_CC_BROTLI);
        let firefox = parse_hex(include_str!(
            "../tests/fixtures/firefox158_client_hello.hex"
        ));
        assert!(!firefox.alps);
        assert_eq!(
            firefox.marks(),
            MARK_RECORD_SIZE_LIMIT
                | MARK_DELEGATED_CREDENTIALS
                | MARK_CC_ZLIB
                | MARK_CC_BROTLI
                | MARK_CC_ZSTD
        );
        // OpenSSL 3.5 (curl).
        let curl = parse_hex(CURL_TLS13);
        assert_eq!(curl.marks(), MARK_CC_ZLIB | MARK_CC_ZSTD);
        assert!(!has_alps(curl.marks()));
    }

    #[test]
    fn a_malformed_cert_compression_body_keeps_the_hello() {
        let base = hex::decode(CURL_TLS13).unwrap();
        // compress_certificate is curl's last extension: len 4, zlib, zstd.
        let at = base.len() - 5;
        assert_eq!(base[at - 4..], [0x00, 0x1b, 0x00, 0x05, 4, 0, 1, 0, 3]);
        let fingerprint = ja4(&parse_client_hello(&base).unwrap());
        // Odd, overlong and empty lists.
        for len in [3, 6, 0] {
            let mut bytes = base.clone();
            bytes[at] = len;
            let ch = parse_client_hello(&bytes).expect("hello kept");
            assert_eq!(ja4(&ch), fingerprint, "{len}");
            assert_eq!(ch.marks(), MARK_CC_OTHER, "{len}");
        }
        // An algorithm nobody registered.
        let mut bytes = base.clone();
        bytes[base.len() - 1] = 0x7f;
        let ch = parse_client_hello(&bytes).unwrap();
        assert_eq!(ch.marks(), MARK_CC_ZLIB | MARK_CC_OTHER);
    }

    #[test]
    fn mark_names_follow_the_bits() {
        assert_eq!(
            mark_names(MARK_RECORD_SIZE_LIMIT | MARK_CC_ZSTD),
            ["record_size_limit", "cc_zstd"]
        );
        assert!(mark_names(0).is_empty());
        assert_eq!(mark_names(u8::MAX), MARK_NAMES);
    }

    #[test]
    fn legacy_classes_are_per_class_and_leave_3des_out() {
        let (rc4, null, export, anon, des) = (
            LEGACY_RC4,
            LEGACY_NULL,
            LEGACY_EXPORT,
            LEGACY_ANON,
            LEGACY_DES,
        );
        for (suite, class) in [
            (0x0005, rc4),
            (0x0003, rc4 | export),
            (0x0017, rc4 | export | anon),
            (0x0065, rc4 | export),
            (0xc015, null | anon),
            (0x001a, anon | des),
            (0x0062, export | des),
            (0x0000, null),
            (0xc0b4, null),
            (0x00a7, anon),
            (0x0009, des),
            // 3DES (Safari and iOS offer these), AES-CBC, TLS 1.3.
            (0x000a, 0),
            (0xc008, 0),
            (0xc012, 0),
            (0x002f, 0),
            (0x1301, 0),
        ] {
            assert_eq!(legacy_class(suite), class, "{suite:#06x}");
        }
        assert_eq!(legacy_names(LEGACY_RC4 | LEGACY_ANON), ["RC4", "anonymous"]);
        assert_eq!(legacy_names(0x1f), LEGACY_NAMES);
        assert!(legacy_names(0).is_empty());
        assert_eq!(legacy_classes(&[0x1301, 0x0005, 0x000a]), LEGACY_RC4);
        assert_eq!(legacy_classes(&[0x0017, 0x0009]), 0x1d);
        assert_eq!(legacy_classes(&[]), 0);
    }

    #[test]
    fn a_prepended_legacy_suite_is_a_legacy_class() {
        let base = hex::decode(CURL_TLS12).unwrap();
        let ch = parse_client_hello(&base).unwrap();
        assert_eq!(legacy_classes(&ch.ciphers), 0);

        let rc4 = with_ciphers_prepended(&base, &[0x0005]);
        let ch = parse_client_hello(&rc4).expect("still parses");
        assert_eq!(ch.ciphers[0], 0x0005);
        let (fingerprint, _) = ja4(&ch);
        assert_eq!(&fingerprint[4..6], "28", "{fingerprint}");
        assert_eq!(legacy_classes(&ch.ciphers), LEGACY_RC4);

        let triple_des = with_ciphers_prepended(&base, &[0x000a, 0xc008, 0xc012]);
        let ch = parse_client_hello(&triple_des).unwrap();
        assert_eq!(legacy_classes(&ch.ciphers), 0);
    }

    #[test]
    fn ja4_r_is_kept_up_to_its_bound() {
        // One suite and `n` signature algorithms: `t12i010100_1301_000d_`,
        // then five bytes an algorithm, the last without its comma.
        let ja4_of = |n: u16| {
            let mut algs = (2 * n).to_be_bytes().to_vec();
            algs.extend((0..n).flat_map(|a| (0x0400 + a).to_be_bytes()));
            ja4(&parse_handshake_clienthello(&bare_hello(&[(0x000d, algs)])).unwrap())
        };
        let fits = (MAX_JA4_R - 20) / 5;
        let (kept, ja4_r) = ja4_of(fits as u16);
        let ja4_r = ja4_r.expect("kept");
        assert_eq!(ja4_r.len(), 20 + 5 * fits);
        assert!(
            ja4_r.starts_with("t12i010100_1301_000d_0400,"),
            "{}",
            &ja4_r[..30]
        );
        let (over, ja4_r) = ja4_of(fits as u16 + 1);
        assert_eq!(ja4_r, None);
        // The hash covers every algorithm still.
        assert_eq!(kept[..11], over[..11]);
        assert_ne!(kept, over);

        // 32,000 suites (64 KiB): none.
        let mut hs = bare_hello(&[]);
        let suites: Vec<u8> = (0x0100u16..)
            .filter(|&c| !is_grease(c))
            .take(32_000)
            .flat_map(u16::to_be_bytes)
            .collect();
        hs.splice(
            39..43,
            [(64_000u16).to_be_bytes().to_vec(), suites].concat(),
        );
        let len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        let ch = parse_handshake_clienthello(&hs).expect("parses");
        assert_eq!(ch.ciphers.len(), 32_000);
        let (fingerprint, ja4_r) = ja4(&ch);
        assert!(fingerprint.starts_with("t12i9900"), "{fingerprint}");
        assert_eq!(ja4_r, None);

        // Every captured hello is kept whole: a browser's is 170-225 bytes,
        // Node 22's 450.
        for h in crate::stack_fp::captured::HELLOS {
            let ja4_r = ja4(&h.parse()).1.expect(h.name);
            assert!(ja4_r.len() <= 450, "{}: {}", h.name, ja4_r.len());
        }
    }

    #[test]
    fn no_captured_client_offers_a_legacy_suite() {
        // Every TCP hello pinned in tests/fixtures: browsers, tools and
        // impersonators, 14 distinct cipher lists. Safari's carry 3DES.
        let mut lists = std::collections::BTreeSet::new();
        for h in crate::stack_fp::captured::HELLOS {
            let ch = h.parse();
            assert_eq!(legacy_classes(&ch.ciphers), 0, "{}", h.name);
            lists.insert(ch.ciphers);
        }
        assert_eq!(lists.len(), 14);
        assert!(lists.iter().any(|l| l.contains(&0x000a)));
    }

    #[test]
    fn malformed_extension_length_fails_open() {
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        let at = extension_length_offset(&bytes);
        bytes[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(parse_client_hello(&bytes).is_none());
    }

    fn stream(bytes: &[u8]) -> StreamHello {
        HelloStream::default().feed(bytes)
    }

    /// `hs` as handshake records of `version`, `n` bytes each.
    fn records_of(hs: &[u8], n: usize, version: u16) -> Vec<u8> {
        let mut out = Vec::new();
        for body in hs.chunks(n) {
            out.push(0x16);
            out.extend(version.to_be_bytes());
            out.extend((body.len() as u16).to_be_bytes());
            out.extend(body);
        }
        out
    }

    /// The handshake bytes of a fixture's handshake records.
    fn joined(mut records: &[u8]) -> Vec<u8> {
        let mut hs = Vec::new();
        while !records.is_empty() {
            let len = usize::from(be16(records, 3).unwrap());
            hs.extend(&records[5..5 + len]);
            records = &records[5 + len..];
        }
        hs
    }

    fn chrome155_record() -> Vec<u8> {
        let hex_str = include_str!("../tests/fixtures/chrome155_client_hello.hex");
        hex::decode(hex_str.trim()).unwrap()
    }

    /// curl's TLS 1.2 hello padded (extension 0x0015) to a handshake message
    /// of `size` bytes, in one record.
    fn padded_hello(size: usize) -> Vec<u8> {
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        let pad = size - (bytes.len() - 5) - 4;
        let mut ext = vec![0x00, 0x15];
        ext.extend((pad as u16).to_be_bytes());
        ext.resize(4 + pad, 0);
        append_extension(&mut bytes, &ext);
        bytes
    }

    const WARNING: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a];

    /// `record`'s first 512 handshake bytes in a record, then `between`, then
    /// the rest of the handshake in one record.
    fn interleaved(record: &[u8], between: &[u8]) -> Vec<u8> {
        let hs = &record[5..];
        let mut out = records_of(&hs[..512], 512, 0x0301);
        out.extend(between);
        out.extend(records_of(&hs[512..], hs.len(), 0x0301));
        out
    }

    #[test]
    fn a_hello_over_several_records_has_the_one_record_ja4() {
        // OpenSSL 3.5's s_client -max_send_frag 512: records of 512, 512,
        // 512 and 16 bytes.
        let frag =
            hex::decode(include_str!("../tests/fixtures/openssl_frag512.hex").trim()).unwrap();
        let StreamHello::Done {
            hello,
            records,
            alerts,
        } = stream(&frag)
        else {
            panic!("no hello");
        };
        assert_eq!((records, alerts), (4, 0));
        assert_eq!(ja4(&hello).0, "t13d301200_1d37bd780c83_ecd0401ec68b");
        let hs = joined(&frag);
        let one = parse_client_hello(&records_of(&hs, hs.len(), 0x0301)).unwrap();
        assert_eq!(ja4(&one), ja4(&hello));
    }

    #[test]
    fn a_hello_in_one_byte_records_fed_a_byte_at_a_time() {
        let record = chrome155_record();
        let want = ja4(&parse_client_hello(&record).unwrap());
        let ones = records_of(&record[5..], 1, 0x0301);
        let StreamHello::Done { hello, records, .. } = stream(&ones) else {
            panic!("no hello");
        };
        assert_eq!((records, ja4(&hello)), (1786, want.clone()));

        let mut s = HelloStream::default();
        let (last, head) = ones.split_last().unwrap();
        for b in head {
            assert!(matches!(s.feed(&[*b]), StreamHello::NeedMore));
            // A record leaves the buffer as it completes: none is read twice.
            assert!(s.pending.len() < 6);
        }
        let StreamHello::Done { hello, records, .. } = s.feed(&[*last]) else {
            panic!("no hello");
        };
        assert_eq!((records, ja4(&hello)), (1786, want));
    }

    #[test]
    fn leading_warning_alerts_are_skipped_up_to_rustls_limit() {
        let record = hex::decode(CURL_TLS13).unwrap();
        let after = |alerts: &[&[u8]]| [alerts.concat(), record.clone()].concat();
        let close_notify: &[u8] = &[0x15, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00];
        assert!(matches!(
            stream(&after(&[&WARNING])),
            StreamHello::Done {
                records: 1,
                alerts: 1,
                ..
            }
        ));
        assert!(matches!(
            stream(&after(&[close_notify])),
            StreamHello::Done { alerts: 1, .. }
        ));
        assert!(matches!(
            stream(&after(&[&WARNING[..]; 4])),
            StreamHello::Done { alerts: 4, .. }
        ));
        for refused in [
            after(&[&WARNING[..]; 5]),
            // Fatal, an unknown level, three bytes.
            after(&[&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]]),
            after(&[&[0x15, 0x03, 0x03, 0x00, 0x02, 0x03, 0x00]]),
            after(&[&[0x15, 0x03, 0x03, 0x00, 0x03, 0x01, 0x00, 0x00]]),
            // Between two records of the hello: an alert, a ChangeCipherSpec.
            interleaved(&record, &WARNING),
            interleaved(&record, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            // An empty handshake record, first or between two.
            [vec![0x16, 0x03, 0x01, 0x00, 0x00], record.clone()].concat(),
            interleaved(&record, &[0x16, 0x03, 0x01, 0x00, 0x00]),
        ] {
            assert!(matches!(stream(&refused), StreamHello::Malformed));
        }
    }

    #[test]
    fn record_versions_and_first_bytes_as_rustls_reads_them() {
        let hs = hex::decode(CURL_TLS13).unwrap()[5..].to_vec();
        for version in [0x0301, 0x0300, 0x03ff, 0x0002, 0xfeff, 0xfefd, 0xfefc] {
            assert!(
                matches!(
                    stream(&records_of(&hs, 700, version)),
                    StreamHello::Done { records: 3, .. }
                ),
                "{version:#06x}"
            );
        }
        for version in [0x0400, 0x0000, 0x0103, 0xfefe] {
            assert!(
                matches!(
                    stream(&records_of(&hs, 700, version)),
                    StreamHello::Malformed
                ),
                "{version:#06x}"
            );
        }
        // Application data, plain HTTP, a ChangeCipherSpec, an SSLv2 hello.
        for first in [0x17, b'G', 0x14, 0x80] {
            let mut bytes = records_of(&hs, hs.len(), 0x0301);
            bytes[0] = first;
            assert!(
                matches!(stream(&bytes), StreamHello::NotTls),
                "{first:#04x}"
            );
        }
        assert!(matches!(stream(b"GET / HTTP/1.1\r\n"), StreamHello::NotTls));
    }

    #[test]
    fn sizes_are_rustls_record_hello_and_buffer_limits() {
        // A record carries up to 18,431 bytes; a longer one is refused even
        // if the same hello in two records is taken.
        let longest = padded_hello(18_431);
        assert_eq!(be16(&longest, 3), Some(18_431));
        assert!(matches!(stream(&longest), StreamHello::Done { .. }));
        let over = padded_hello(18_432);
        assert!(matches!(stream(&over), StreamHello::Malformed));
        let split = records_of(&over[5..], 16_384, 0x0303);
        assert!(matches!(
            stream(&split),
            StreamHello::Done { records: 2, .. }
        ));
        // A 40,000-byte hello in 16 KiB records.
        let big = padded_hello(40_000);
        let big = records_of(&big[5..], 16_384, 0x0301);
        assert!(matches!(stream(&big), StreamHello::Done { records: 3, .. }));

        // A handshake length over 0xffff is refused once its 4 bytes are in.
        let mut s = HelloStream::default();
        assert!(matches!(
            s.feed(&[0x16, 0x03, 0x01, 0x00, 0x03, 0x01, 0x01, 0x00]),
            StreamHello::NeedMore
        ));
        assert!(matches!(
            s.feed(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00]),
            StreamHello::Malformed
        ));

        // 0xffff bytes of a hello's records, headers included, and no more:
        // a 16,000-byte hello in 1-byte records never completes.
        let mut dribble = vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x3e, 0x80];
        while dribble.len() < MAX_WIRE + 6 {
            dribble.extend([0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
        }
        assert!(matches!(
            stream(&dribble[..MAX_WIRE]),
            StreamHello::NeedMore
        ));
        assert!(matches!(
            stream(&dribble[..MAX_WIRE + 1]),
            StreamHello::Malformed
        ));
        // Leading alerts are not part of it.
        let alerts = [WARNING; 4].concat();
        let late = [alerts.as_slice(), &dribble[..MAX_WIRE]].concat();
        assert!(matches!(stream(&late), StreamHello::NeedMore));
    }

    #[test]
    fn a_non_hello_first_message_or_a_hello_we_cannot_parse_is_malformed() {
        // A ServerHello, and a ClientHello whose extensions overrun it.
        let server_hello = [0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        assert!(matches!(stream(&server_hello), StreamHello::Malformed));
        let mut bytes = hex::decode(CURL_TLS12).unwrap();
        let at = extension_length_offset(&bytes);
        bytes[at..at + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(stream(&bytes), StreamHello::Malformed));
        // Bytes after the hello are not read.
        let mut with_ccs = hex::decode(CURL_TLS12).unwrap();
        with_ccs.extend([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert!(matches!(stream(&with_ccs), StreamHello::Done { .. }));
    }

    /// Whether rustls 0.23's server, fed `bytes` as a connection's first
    /// bytes, took a ClientHello: it got as far as choosing a certificate.
    fn rustls_takes(bytes: &[u8]) -> bool {
        use std::sync::Arc;
        #[derive(Debug)]
        struct NoCert;
        impl rustls::server::ResolvesServerCert for NoCert {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                None
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(NoCert));
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut rd = bytes;
        while !rd.is_empty() {
            if conn.read_tls(&mut rd).is_err() {
                return false;
            }
            match conn.process_new_packets() {
                Ok(_) => {}
                Err(rustls::Error::General(e)) => {
                    return e == "no server certificate chain resolved";
                }
                Err(_) => return false,
            }
        }
        false
    }

    #[test]
    fn the_stream_takes_what_our_rustls_takes() {
        let curl = hex::decode(CURL_TLS13).unwrap();
        let chrome = chrome155_record();
        let frag =
            hex::decode(include_str!("../tests/fixtures/openssl_frag512.hex").trim()).unwrap();
        let after = |alerts: usize| [WARNING.repeat(alerts), curl.clone()].concat();
        let big = padded_hello(40_000);
        // A hello of `size` handshake bytes in 9,907 records, all but the
        // last of one byte: its records end at byte 65,535 for 16,000.
        let ending_at = |size: usize| {
            let hs = &padded_hello(size)[5..];
            let mut out = records_of(&hs[..9_906], 1, 0x0301);
            out.extend(records_of(&hs[9_906..], MAX_RECORD, 0x0301));
            out
        };
        let (fits, over) = (ending_at(16_000), ending_at(16_001));
        assert_eq!((fits.len(), over.len()), (65_535, 65_536));
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("one record", curl.clone()),
            ("openssl 512", frag),
            ("1-byte records", records_of(&chrome[5..], 1, 0x0301)),
            ("4 alerts", after(4)),
            ("5 alerts", after(5)),
            (
                "fatal alert",
                [vec![0x15, 3, 3, 0, 2, 2, 0x28], curl.clone()].concat(),
            ),
            ("alert between", interleaved(&curl, &WARNING)),
            ("ccs between", interleaved(&curl, &[0x14, 3, 3, 0, 1, 1])),
            (
                "ccs first",
                [vec![0x14, 3, 3, 0, 1, 1], curl.clone()].concat(),
            ),
            (
                "empty record",
                [vec![0x16, 3, 1, 0, 0], curl.clone()].concat(),
            ),
            ("ssl2 version", records_of(&curl[5..], 512, 0x0002)),
            ("dtls version", records_of(&curl[5..], 512, 0xfefd)),
            ("version 0x03ff", records_of(&curl[5..], 512, 0x03ff)),
            ("version 0x0400", records_of(&curl[5..], 512, 0x0400)),
            ("18431-byte record", padded_hello(18_431)),
            ("18432-byte record", padded_hello(18_432)),
            ("40 KB hello", records_of(&big[5..], 16_384, 0x0301)),
            (
                "12,000-byte hello in 1-byte records",
                records_of(&padded_hello(12_000)[5..], 1, 0x0301),
            ),
            ("records ending at byte 65,535", fits),
            ("records ending at byte 65,536", over),
            ("plain HTTP", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec()),
        ];
        for (name, bytes) in cases {
            let takes = rustls_takes(&bytes);
            let ours = matches!(stream(&bytes), StreamHello::Done { .. });
            assert_eq!(ours, takes, "{name}");
            // And fed as the socket hands it over, 4 KiB at a time.
            let mut s = HelloStream::default();
            let read = bytes
                .chunks(4096)
                .map(|chunk| s.feed(chunk))
                .find(|out| !matches!(out, StreamHello::NeedMore));
            let ours = matches!(read, Some(StreamHello::Done { .. }));
            assert_eq!(ours, takes, "{name}, 4 KiB reads");
        }
    }

    /// A handshake-message ClientHello (no record header) with its extension
    /// blocks, as (type, body) in wire order, changed by `edit`; the lengths
    /// follow.
    fn with_extensions(hs: &[u8], edit: impl FnOnce(&mut Vec<(u16, Vec<u8>)>)) -> Vec<u8> {
        let mut at = 4 + 2 + 32;
        at += 1 + usize::from(hs[at]);
        at += 2 + usize::from(u16::from_be_bytes([hs[at], hs[at + 1]]));
        at += 1 + usize::from(hs[at]);
        let mut blocks = Vec::new();
        let mut pos = at + 2;
        while pos < hs.len() {
            let len = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
            let kind = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            blocks.push((kind, hs[pos + 4..pos + 4 + len].to_vec()));
            pos += 4 + len;
        }
        edit(&mut blocks);
        let mut exts = Vec::new();
        for (kind, body) in blocks {
            exts.extend_from_slice(&kind.to_be_bytes());
            exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
            exts.extend_from_slice(&body);
        }
        let mut out = hs[..at].to_vec();
        out.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        out.extend_from_slice(&exts);
        let len = (out.len() - 4) as u32;
        out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        out
    }

    #[test]
    fn extensions_ascending_is_a_template_mark() {
        use crate::quic_hello::tests::fixture_hello;
        let quic = |name: &str| parse_handshake_clienthello(&fixture_hello(name)).unwrap();
        // Chrome 113-155 over QUIC, every pinned TCP hello and /ws hello,
        // and the other QUIC stacks: shuffled or in a library's own order.
        for name in crate::quic_fp::tests::CHROME_HELLOS {
            assert!(!quic(name).extensions_ascending(), "{name}");
        }
        for hello in crate::stack_fp::captured::HELLOS {
            assert!(!hello.parse().extensions_ascending(), "{}", hello.name);
        }
        for ws in crate::stack_fp::captured::chrome155_ws() {
            assert!(!ws.extensions_ascending());
        }
        // GoodbyeDPI's decoy: a table order.
        let fake = include_str!("../tests/fixtures/goodbyedpi_fake_client_hello.hex");
        assert!(!parse_hex(fake).extensions_ascending());
        for name in [
            "firefox158",
            "quinn0.11",
            "quic-go0.54",
            "curl8.14_openssl3.5",
        ] {
            assert!(!quic(name).extensions_ascending(), "{name}");
        }
        // curl_cffi 0.16.3's chrome150 over QUIC: sorted.
        let cffi = fixture_hello("curlcffi0163_chrome150");
        assert!(quic("curlcffi0163_chrome150").extensions_ascending());

        let parsed = |hs: Vec<u8>| parse_handshake_clienthello(&hs).expect("parses");
        // Chrome's own hello, its blocks sorted and nothing else changed.
        let chrome = fixture_hello("chrome155_headless_shell");
        let sorted = parsed(with_extensions(&chrome, |b| {
            b.sort_by_key(|(kind, _)| *kind)
        }));
        assert_eq!(
            sorted.extensions.len(),
            quic("chrome155_headless_shell").extensions.len()
        );
        assert!(sorted.extensions_ascending());
        // A resumption's pre_shared_key goes last: set aside.
        let psk = (0x0029, vec![0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let resumed = parsed(with_extensions(&cffi, |b| b.push(psk.clone())));
        assert_eq!(resumed.extensions.last(), Some(&0x0029));
        assert!(resumed.extensions_ascending());
        // Anywhere else it breaks the order.
        let moved = parsed(with_extensions(&cffi, |b| {
            let at = b.iter().position(|(kind, _)| *kind == 0x0033).unwrap();
            b.insert(at + 1, psk.clone());
        }));
        assert!(!moved.extensions_ascending());
        // Ten sorted extensions are too few to judge.
        let ten = parsed(with_extensions(&cffi, |b| {
            b.retain(|(kind, _)| *kind != 0x44cd)
        }));
        assert_eq!(ten.extensions.len(), SORTED_EXTENSIONS_MIN - 1);
        assert!(!ten.extensions_ascending());
        // Two equal neighbours are not ascending.
        let twice = parsed(with_extensions(&cffi, |b| {
            let last = b.last().unwrap().clone();
            b.push(last);
        }));
        assert!(!twice.extensions_ascending());
    }
}
