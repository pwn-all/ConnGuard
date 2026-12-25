//! Each QUIC connection's own ClientHello, read in-process.
//!
//! The sniffer's JA4q ([`crate::quic_fp`]) is keyed by address and falls back
//! per IP, so behind a CGNAT it may be a neighbour's. Here the TLS session
//! quinn starts for a connection is wrapped ([`TapServerConfig`]) and the
//! CRYPTO bytes it reads are parsed once the ClientHello is complete: exact
//! for that connection, and available whatever the capture saw. Requests of
//! the connection carry the result as an `Arc<QuicHello>` extension.

use std::any::Any;
use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn::{ConnectionId, Side};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;

use crate::quic_fp::{self, QuicTps};

/// What one QUIC connection's ClientHello says about its client.
#[derive(Debug)]
pub(crate) struct QuicHello {
    pub(crate) ja4q: String,
    pub(crate) alpn: Vec<String>,
    pub(crate) semantic_issues: u8,
    pub(crate) hello_bytes: u16,
    pub(crate) tls_grease: bool,
    /// `tls_fp::MARK_*` bits of the hello.
    pub(crate) marks: u8,
    /// The QUIC version of the connection.
    pub(crate) version: u32,
    /// `None` when the hello carried no transport parameters or they did not
    /// parse.
    pub(crate) tps: Option<QuicTps>,
    /// `tls_fp::ClientHello::extensions_ascending` of this hello.
    pub(crate) extensions_ascending: bool,
}

impl QuicHello {
    fn parse(hs: &[u8], version: u32) -> Option<QuicHello> {
        let ch = crate::tls_fp::parse_handshake_clienthello(hs)?;
        let (ja4q, _) = crate::tls_fp::ja4_proto(&ch, 'q');
        // The parameters rustls reads for this version: drafts 29-32 carry
        // them under the draft codepoint.
        let tp = if quic_fp::is_draft_29_to_32(version) {
            ch.quic_tp_draft.as_deref()
        } else {
            ch.quic_tp.as_deref()
        };
        Some(QuicHello {
            ja4q,
            semantic_issues: ch.semantic_issues,
            hello_bytes: ch.hello_len.min(u16::MAX as usize) as u16,
            tls_grease: ch.has_grease,
            marks: ch.marks(),
            extensions_ascending: ch.extensions_ascending(),
            version,
            tps: tp.and_then(quic_fp::parse_transport_parameters),
            alpn: ch.alpns,
        })
    }
}

/// Larger than any browser's ClientHello (Chrome with ML-KEM: about 1.9 KB).
const MAX_HELLO: usize = 16 * 1024;

/// Collects the first CRYPTO bytes of a connection until they hold the whole
/// ClientHello, then keeps only what was parsed from it.
#[derive(Default)]
pub(crate) struct HelloTap {
    buf: Vec<u8>,
    done: bool,
    pub(crate) hello: Option<Arc<QuicHello>>,
}

impl HelloTap {
    pub(crate) fn feed(&mut self, bytes: &[u8], version: u32) {
        if self.done {
            return;
        }
        let room = MAX_HELLO.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
        let need = match quic_fp::handshake_total_len(&self.buf) {
            Some(need) if need <= MAX_HELLO => need,
            Some(_) => return self.finish(None),
            // Four bytes that do not start a ClientHello.
            None if self.buf.len() >= 4 => return self.finish(None),
            None => return,
        };
        if self.buf.len() >= need {
            let hello = QuicHello::parse(&self.buf[..need], version);
            self.finish(hello);
        }
    }

    fn finish(&mut self, hello: Option<QuicHello>) {
        self.done = true;
        self.buf = Vec::new();
        self.hello = hello.map(Arc::new);
    }
}

/// quinn's rustls server config, with every session it starts tapped.
pub(crate) struct TapServerConfig {
    inner: Arc<QuicServerConfig>,
}

impl TapServerConfig {
    pub(crate) fn new(inner: Arc<QuicServerConfig>) -> Self {
        TapServerConfig { inner }
    }
}

impl crypto::ServerConfig for TapServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.inner.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.inner.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        Box::new(TapSession {
            inner: self.inner.clone().start_session(version, params),
            tap: HelloTap::default(),
            version,
        })
    }
}

/// The handshake data of a tapped session: rustls' own (downcast `inner` to
/// `quinn::crypto::rustls::HandshakeData`) and the parsed ClientHello.
pub(crate) struct TapHandshake {
    pub(crate) inner: Box<dyn Any>,
    pub(crate) hello: Option<Arc<QuicHello>>,
}

/// A TLS session that shows its CRYPTO input to a [`HelloTap`] first and
/// otherwise is the session it wraps.
struct TapSession {
    inner: Box<dyn crypto::Session>,
    tap: HelloTap,
    version: u32,
}

impl crypto::Session for TapSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data().map(|inner| {
            Box::new(TapHandshake {
                inner,
                hello: self.tap.hello.clone(),
            }) as Box<dyn Any>
        })
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.tap.feed(buf, self.version);
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A captured QUIC ClientHello (the CRYPTO stream's first message).
    pub(crate) fn fixture_hello(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/tests/fixtures/{name}_quic_client_hello.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
    }

    /// The hello quinn's session would hand a tap for that fixture.
    pub(crate) fn tapped(name: &str) -> Arc<QuicHello> {
        let mut tap = HelloTap::default();
        tap.feed(&fixture_hello(name), quic_fp::QUIC_V1);
        tap.hello.expect("fixture parses")
    }

    #[test]
    fn a_hello_fed_in_pieces_is_parsed_once_complete() {
        let hs = fixture_hello("chrome155_headless_shell");
        let mut tap = HelloTap::default();
        let (a, rest) = hs.split_at(3); // not even the handshake header yet
        let (b, c) = rest.split_at(1200);
        tap.feed(a, quic_fp::QUIC_V1);
        tap.feed(b, quic_fp::QUIC_V1);
        assert!(!tap.done && tap.hello.is_none());
        // The client's Finished arrives later on the same stream.
        let mut tail = c.to_vec();
        tail.extend_from_slice(&[0x14, 0, 0, 32]);
        tap.feed(&tail, quic_fp::QUIC_V1);
        let hello = tap.hello.as_ref().expect("complete hello");
        assert_eq!(hello.ja4q, "q13d0311h3_55b375c5d22e_653d80c3fe9d");
        assert_eq!(hello.tps.as_ref().unwrap().summary(), "g1v1r1");
        assert_eq!(hello.alpn, ["h3"]);
        assert_eq!(hello.version, quic_fp::QUIC_V1);
        // Chrome greases its QUIC transport parameters, not this TLS hello.
        assert!(!hello.tls_grease);
        let marks = crate::tls_fp::MARK_ALPS_NEW | crate::tls_fp::MARK_CC_BROTLI;
        assert_eq!(hello.marks, marks);
        assert_eq!(usize::from(hello.hello_bytes), hs.len());
        assert!(tap.buf.is_empty(), "nothing kept but the parsed hello");
    }

    /// `hello` with extension `from` renamed `to`.
    fn rename_extension(hello: &[u8], from: u16, to: u16) -> Vec<u8> {
        let mut out = hello.to_vec();
        // Handshake header, legacy version and random, then the session id,
        // the cipher suites and the compression methods.
        let mut pos = 4 + 2 + 32;
        pos += 1 + usize::from(out[pos]);
        pos += 2 + usize::from(u16::from_be_bytes([out[pos], out[pos + 1]]));
        pos += 1 + usize::from(out[pos]);
        pos += 2; // extensions length
        while pos + 4 <= out.len() {
            let kind = u16::from_be_bytes([out[pos], out[pos + 1]]);
            if kind == from {
                out[pos..pos + 2].copy_from_slice(&to.to_be_bytes());
                return out;
            }
            pos += 4 + usize::from(u16::from_be_bytes([out[pos + 2], out[pos + 3]]));
        }
        panic!("no extension {from:04x}");
    }

    #[test]
    fn drafts_29_to_32_carry_their_parameters_under_the_draft_codepoint() {
        let parsed = |hello: &[u8], version| {
            let mut tap = HelloTap::default();
            tap.feed(hello, version);
            let tps = tap.hello.expect("parses").tps.clone();
            tps.map(|t| t.summary())
        };
        let v1 = fixture_hello("quinn0.11");
        let draft = rename_extension(&v1, 0x0039, 0xffa5);
        assert_eq!(parsed(&draft, 0xff00_001d).as_deref(), Some("g1v0r0"));
        assert_eq!(parsed(&draft, 0xff00_0020).as_deref(), Some("g1v0r0"));
        // The codepoint rustls does not read for the version is not read here.
        assert_eq!(parsed(&draft, quic_fp::QUIC_V1), None);
        assert_eq!(parsed(&draft, 0xff00_0021), None);
        assert_eq!(parsed(&v1, 0xff00_001d), None);
        assert_eq!(parsed(&v1, quic_fp::QUIC_V1).as_deref(), Some("g1v0r0"));
    }

    #[test]
    fn curl_cffi_s_chrome_hello_matches_every_fact_the_other_quic_rules_read() {
        // curl_cffi 0.16.3's chrome150 QUIC hello is the headless shell's in
        // every fact `stack_fp::quic_mismatch` and the TLS rules read.
        let cffi = tapped("curlcffi0163_chrome150");
        let chrome = tapped("chrome155_headless_shell");
        assert_eq!(cffi.ja4q, "q13d0311h3_55b375c5d22e_653d80c3fe9d");
        assert_eq!(cffi.ja4q, chrome.ja4q);
        let marks = crate::tls_fp::MARK_ALPS_NEW | crate::tls_fp::MARK_CC_BROTLI;
        assert_eq!((cffi.marks, chrome.marks), (marks, marks));
        for hello in [&cffi, &chrome] {
            assert_eq!(hello.tps.as_ref().unwrap().summary(), "g1v1r1");
            assert!(!hello.tls_grease);
            assert_eq!(hello.alpn, ["h3"]);
            assert_eq!(hello.version, quic_fp::QUIC_V1);
            assert_eq!(hello.semantic_issues, 0);
        }
        // Only the order of its extensions differs.
        assert!(cffi.extensions_ascending);
        assert!(!chrome.extensions_ascending);
    }

    #[test]
    fn a_malformed_hello_ends_the_tap_without_a_hello() {
        let mut tap = HelloTap::default();
        tap.feed(&[0x02, 0, 0, 4, 1, 2, 3, 4], quic_fp::QUIC_V1); // not a ClientHello
        assert!(tap.done && tap.hello.is_none());
        tap.feed(&fixture_hello("chrome155_full"), quic_fp::QUIC_V1);
        assert!(tap.hello.is_none(), "later bytes are ignored");

        // Complete, but its body does not parse.
        let mut tap = HelloTap::default();
        tap.feed(&[0x01, 0, 0, 4, 3, 3, 0, 0], quic_fp::QUIC_V1);
        assert!(tap.done && tap.hello.is_none());
    }

    #[test]
    fn more_than_sixteen_kib_without_a_hello_gives_up() {
        let mut tap = HelloTap::default();
        // A header promising 20 000 bytes, sent in 1 KiB pieces.
        tap.feed(&[0x01, 0x00, 0x4e, 0x20], quic_fp::QUIC_V1);
        for _ in 0..17 {
            tap.feed(&[0u8; 1024], quic_fp::QUIC_V1);
        }
        assert!(tap.done && tap.hello.is_none());
        assert!(tap.buf.is_empty());
    }
}
