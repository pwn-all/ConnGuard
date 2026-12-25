//! The client's HTTP/3 request preface, the h3 counterpart of
//! [`crate::stack_fp::H2Print`]: the SETTINGS on its control stream and the
//! pseudo-header order of its first request.
//!
//! The QUIC streams h3 reads are wrapped ([`TapConn`]) and their first bytes
//! copied as h3 consumes them; what h3 reads is unchanged. One [`H3Tap`] per
//! connection, carried by each of its requests as an extension, lives as long
//! as the connection and holds at most 512 bytes of the control stream and
//! the pseudo-header order of the first request (its HEADERS frame, up to
//! 4 KiB, is buffered only until it is complete; no header value is kept).
//!
//! Chromium's HTTP/3 (quiche) sends a GREASE setting and the pseudo-headers
//! `:method :authority :scheme :path`, build constants from Chrome 120 to 155
//! (`tests/fixtures/*_h3_*`). curl (nghttp3), quinn, quic-go and older
//! curl_cffi Chrome profiles send another order or no GREASE setting.

use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use serde::Serialize;

use crate::quic_fp::read_varint;

/// Bytes kept of the client's control stream; its SETTINGS frame comes first.
const CONTROL_BYTES: usize = 512;
/// Bytes buffered of a request stream for its HEADERS frame.
const HEADERS_BYTES: usize = 4096;
/// SETTINGS pairs kept (quiche sends 5).
const MAX_SETTINGS: usize = 16;

/// What one connection's client has sent so far on its control stream and
/// its first request stream.
#[derive(Clone, Default)]
pub(crate) struct H3Tap(Arc<Mutex<TapState>>);

#[derive(Default)]
struct TapState {
    /// The first bytes of the client's control stream, its type included.
    control: Vec<u8>,
    /// The pseudo-header order of the first complete HEADERS frame on any
    /// client request stream (`""` when it cannot be read).
    pseudo: Option<String>,
}

/// The client's HTTP/3 request preface, as far as it identifies the stack.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct H3Print {
    /// The control stream's SETTINGS in the order sent (at most 16); `None`
    /// until a complete SETTINGS frame was read.
    pub settings: Option<Vec<(u64, u64)>>,
    /// Pseudo-header order of the connection's first request, e.g. `m,a,s,p`;
    /// empty unless all four were read from the static table or plain literals.
    pub pseudo: String,
}

/// A reserved (GREASE) setting id, `0x1f * N + 0x21` (RFC 9114 §7.2.4.1).
pub(crate) fn grease(id: u64) -> bool {
    id >= 0x21 && (id - 0x21) % 0x1f == 0
}

impl H3Print {
    /// `SETTINGS|pseudo-order`: the first 8 settings as `id:value`, a GREASE
    /// setting as a bare `G` (its id and value are random per connection),
    /// `-` before SETTINGS were read.
    pub(crate) fn summary(&self) -> String {
        let settings = match &self.settings {
            None => "-".to_owned(),
            Some(settings) => {
                let mut parts: Vec<String> = settings
                    .iter()
                    .take(8)
                    .map(|&(k, v)| {
                        if grease(k) {
                            "G".to_owned()
                        } else {
                            format!("{k}:{v}")
                        }
                    })
                    .collect();
                if settings.len() > 8 {
                    parts.push("…".to_owned());
                }
                parts.join(";")
            }
        };
        format!("{settings}|{}", self.pseudo)
    }

    /// A coarse class for the decision log: the pseudo order and whether a
    /// GREASE setting was among the n settings, e.g. `m,a,s,p|G5`.
    pub(crate) fn class(&self) -> String {
        let pseudo = if self.pseudo.is_empty() {
            "?"
        } else {
            &self.pseudo
        };
        let settings = match &self.settings {
            None => "-".to_owned(),
            Some(s) if s.iter().any(|&(k, _)| grease(k)) => format!("G{}", s.len()),
            Some(s) => format!("nogrease{}", s.len()),
        };
        format!("{pseudo}|{settings}")
    }
}

impl H3Tap {
    /// The preface read so far.
    pub(crate) fn print(&self) -> Option<H3Print> {
        let state = self.0.lock().ok()?;
        Some(H3Print {
            settings: settings(&state.control),
            pseudo: state.pseudo.clone().unwrap_or_default(),
        })
    }

    /// A tap that read `control` and a request whose HEADERS payload is
    /// `headers`.
    #[cfg(test)]
    pub(crate) fn from_parts(control: Vec<u8>, headers: Option<Vec<u8>>) -> Self {
        let pseudo = headers.map(|h| pseudo_order(&h).unwrap_or_default());
        H3Tap(Arc::new(Mutex::new(TapState { control, pseudo })))
    }
}

/// One complete HTTP/3 frame at `pos`: its type and payload.
fn frame<'a>(b: &'a [u8], pos: &mut usize) -> Option<(u64, &'a [u8])> {
    let mut p = *pos;
    let kind = read_varint(b, &mut p)?;
    let len = usize::try_from(read_varint(b, &mut p)?).ok()?;
    let payload = b.get(p..p.checked_add(len)?)?;
    *pos = p + len;
    Some((kind, payload))
}

/// The SETTINGS of a control stream whose first frame is a complete SETTINGS
/// frame.
fn settings(control: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut pos = 0;
    if read_varint(control, &mut pos)? != 0x00 {
        return None;
    }
    let (0x04, payload) = frame(control, &mut pos)? else {
        return None;
    };
    let mut pairs = Vec::new();
    let mut p = 0;
    while p < payload.len() {
        let id = read_varint(payload, &mut p)?;
        let value = read_varint(payload, &mut p)?;
        if pairs.len() < MAX_SETTINGS {
            pairs.push((id, value));
        }
    }
    Some(pairs)
}

/// The first HEADERS frame's payload among the complete frames of a request
/// stream.
fn first_headers(b: &[u8]) -> Option<&[u8]> {
    let mut pos = 0;
    loop {
        if let (0x01, payload) = frame(b, &mut pos)? {
            return Some(payload);
        }
    }
}

/// QPACK prefixed integer (RFC 9204 §4.1.1) with a `bits`-bit prefix.
fn qpack_int(b: &[u8], pos: &mut usize, bits: u8) -> Option<u64> {
    let max = (1u64 << bits) - 1;
    let mut value = u64::from(*b.get(*pos)?) & max;
    *pos += 1;
    if value < max {
        return Some(value);
    }
    let mut shift = 0;
    loop {
        let byte = *b.get(*pos)?;
        *pos += 1;
        value += u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
}

/// Skip a QPACK string literal (H bit and 7-bit length prefix).
fn skip_string(b: &[u8], pos: &mut usize) -> Option<()> {
    let len = usize::try_from(qpack_int(b, pos, 7)?).ok()?;
    let end = pos.checked_add(len)?;
    (end <= b.len()).then(|| *pos = end)
}

/// Pseudo-header of a QPACK static table entry (RFC 9204 Appendix A).
fn static_pseudo(index: u64) -> Option<&'static str> {
    match index {
        0 => Some("a"),
        1 => Some("p"),
        15..=21 => Some("m"),
        22 | 23 => Some("s"),
        _ => None,
    }
}

/// Pseudo-header order of one encoded field section. Fails (`None`) on
/// anything but a section without dynamic table references whose first four
/// field lines are the four request pseudo-headers, each once, from the static
/// table or as plain (not Huffman) literal names.
fn pseudo_order(block: &[u8]) -> Option<String> {
    let mut pos = 0;
    if qpack_int(block, &mut pos, 8)? != 0 {
        return None; // Required Insert Count: refers to the dynamic table
    }
    qpack_int(block, &mut pos, 7)?; // sign and Delta Base
    let mut order: Vec<&str> = Vec::with_capacity(4);
    while order.len() < 4 {
        let b = *block.get(pos)?;
        let tag = if b & 0x80 != 0 {
            // Indexed field line, static (T) only.
            if b & 0x40 == 0 {
                return None;
            }
            static_pseudo(qpack_int(block, &mut pos, 6)?)?
        } else if b & 0xc0 == 0x40 {
            // Literal with a static (T) name reference.
            if b & 0x10 == 0 {
                return None;
            }
            let tag = static_pseudo(qpack_int(block, &mut pos, 4)?)?;
            skip_string(block, &mut pos)?;
            tag
        } else if b & 0xe0 == 0x20 {
            // Literal with a literal name, not Huffman-coded (H).
            if b & 0x08 != 0 {
                return None;
            }
            let len = usize::try_from(qpack_int(block, &mut pos, 3)?).ok()?;
            let name = block.get(pos..pos.checked_add(len)?)?;
            pos += len;
            let tag = crate::stack_fp::literal_pseudo(name)?;
            skip_string(block, &mut pos)?;
            tag
        } else {
            return None; // post-base references
        };
        if order.contains(&tag) {
            return None;
        }
        order.push(tag);
    }
    Some(order.join(","))
}

// ---------------------------------------------------------------------------
// The h3 transport traits, delegated, with the client's streams tapped.
// ---------------------------------------------------------------------------

/// A QUIC connection whose client-opened streams copy their first bytes into
/// an [`H3Tap`].
pub(crate) struct TapConn<C> {
    inner: C,
    tap: H3Tap,
}

impl<C> TapConn<C> {
    pub(crate) fn new(inner: C, tap: H3Tap) -> Self {
        TapConn { inner, tap }
    }
}

/// Opens server streams, which are not tapped.
pub(crate) struct TapOpen<O>(O);

/// A client unidirectional stream: the control stream's first bytes are kept.
pub(crate) struct TapRecv<R> {
    inner: R,
    /// `None` once this stream has nothing more to give.
    tap: Option<H3Tap>,
    buf: Vec<u8>,
    /// This is the connection's control stream.
    control: bool,
}

/// A request stream: its first HEADERS frame is kept unless another stream's
/// came first.
pub(crate) struct TapBidi<S> {
    inner: S,
    /// `None` for server-opened streams and once done.
    tap: Option<H3Tap>,
    buf: Vec<u8>,
}

impl<R> TapRecv<R> {
    fn see(&mut self, data: &[u8]) {
        let Some(tap) = &self.tap else {
            return;
        };
        let room = CONTROL_BYTES - self.buf.len();
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        let mut pos = 0;
        let keep = match read_varint(&self.buf, &mut pos) {
            None => true, // the stream type is still incomplete
            Some(0x00) => tap.0.lock().is_ok_and(|mut state| {
                if !self.control {
                    // Only the first control stream: a second one is a
                    // connection error to h3.
                    if !state.control.is_empty() {
                        return false;
                    }
                    self.control = true;
                }
                state.control.clone_from(&self.buf);
                self.buf.len() < CONTROL_BYTES && settings(&self.buf).is_none()
            }),
            Some(_) => false, // QPACK, push or reserved stream
        };
        if !keep {
            self.tap = None;
            self.buf = Vec::new();
        }
    }
}

impl<S> TapBidi<S> {
    fn see(&mut self, data: &[u8]) {
        let Some(tap) = &self.tap else {
            return;
        };
        let keep = tap.0.lock().is_ok_and(|mut state| {
            if state.pseudo.is_some() {
                return false;
            }
            let room = HEADERS_BYTES - self.buf.len();
            self.buf.extend_from_slice(&data[..data.len().min(room)]);
            if let Some(payload) = first_headers(&self.buf) {
                state.pseudo = Some(pseudo_order(payload).unwrap_or_default());
                return false;
            }
            self.buf.len() < HEADERS_BYTES
        });
        if !keep {
            self.tap = None;
            self.buf = Vec::new();
        }
    }
}

impl<B, C> quic::OpenStreams<B> for TapConn<C>
where
    B: Buf,
    C: quic::OpenStreams<B>,
    C::BidiStream: quic::RecvStream<Buf = Bytes>,
{
    type SendStream = C::SendStream;
    type BidiStream = TapBidi<C::BidiStream>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.inner.poll_open_bidi(cx).map_ok(TapBidi::untapped)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        self.inner.close(code, reason)
    }
}

impl<B, C> quic::Connection<B> for TapConn<C>
where
    B: Buf,
    C: quic::Connection<B>,
    C::RecvStream: quic::RecvStream<Buf = Bytes>,
    C::BidiStream: quic::RecvStream<Buf = Bytes>,
{
    type RecvStream = TapRecv<C::RecvStream>;
    type OpenStreams = TapOpen<C::OpenStreams>;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let tap = &self.tap;
        self.inner.poll_accept_recv(cx).map_ok(|inner| TapRecv {
            inner,
            tap: Some(tap.clone()),
            buf: Vec::new(),
            control: false,
        })
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let tap = &self.tap;
        self.inner.poll_accept_bidi(cx).map_ok(|inner| TapBidi {
            inner,
            tap: Some(tap.clone()),
            buf: Vec::new(),
        })
    }

    fn opener(&self) -> Self::OpenStreams {
        TapOpen(self.inner.opener())
    }
}

impl<B, O> quic::OpenStreams<B> for TapOpen<O>
where
    B: Buf,
    O: quic::OpenStreams<B>,
    O::BidiStream: quic::RecvStream<Buf = Bytes>,
{
    type SendStream = O::SendStream;
    type BidiStream = TapBidi<O::BidiStream>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        self.0.poll_open_bidi(cx).map_ok(TapBidi::untapped)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        self.0.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        self.0.close(code, reason)
    }
}

impl<S> TapBidi<S> {
    fn untapped(inner: S) -> Self {
        TapBidi {
            inner,
            tap: None,
            buf: Vec::new(),
        }
    }
}

impl<R: quic::RecvStream<Buf = Bytes>> quic::RecvStream for TapRecv<R> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let polled = self.inner.poll_data(cx);
        if let Poll::Ready(Ok(Some(data))) = &polled {
            self.see(data);
        }
        polled
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code)
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<S: quic::RecvStream<Buf = Bytes>> quic::RecvStream for TapBidi<S> {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let polled = self.inner.poll_data(cx);
        if let Poll::Ready(Ok(Some(data))) = &polled {
            self.see(data);
        }
        polled
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code)
    }

    fn recv_id(&self) -> StreamId {
        self.inner.recv_id()
    }
}

impl<B: Buf, S: quic::SendStream<B>> quic::SendStream<B> for TapBidi<S> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.inner.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.inner.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.inner.send_id()
    }
}

/// Splitting keeps the receive half tapped.
impl<B, S> quic::BidiStream<B> for TapBidi<S>
where
    B: Buf,
    S: quic::BidiStream<B> + quic::RecvStream<Buf = Bytes>,
    S::RecvStream: quic::RecvStream<Buf = Bytes>,
{
    type SendStream = S::SendStream;
    type RecvStream = TapBidi<S::RecvStream>;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        let (send, recv) = self.inner.split();
        let recv = TapBidi {
            inner: recv,
            tap: self.tap,
            buf: self.buf,
        };
        (send, recv)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/tests/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
        hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
    }

    /// The preface a captured client sent: its control stream (when captured)
    /// and the HEADERS frame of its first request.
    pub(crate) fn captured(name: &str) -> H3Tap {
        let control_path = format!(
            "{}/tests/fixtures/{name}_h3_control_stream.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        let control = std::path::Path::new(&control_path)
            .exists()
            .then(|| fixture(&format!("{name}_h3_control_stream")))
            .unwrap_or_default();
        H3Tap::from_parts(control, Some(fixture(&format!("{name}_h3_headers"))))
    }

    pub(crate) fn print(name: &str) -> H3Print {
        captured(name).print().unwrap()
    }

    const CHROMES: [&str; 3] = [
        "chrome120_headless_shell",
        "chrome155_headless_shell",
        "chrome155_full",
    ];

    #[test]
    fn chromium_sends_a_grease_setting_and_m_a_s_p() {
        for name in CHROMES {
            let p = print(name);
            let settings = p.settings.as_ref().unwrap();
            assert_eq!(
                settings[..4],
                [(1, 65536), (6, 262_144), (7, 100), (0x33, 1)],
                "{name}"
            );
            assert_eq!(settings.len(), 5, "{name}");
            assert!(grease(settings[4].0), "{name}: {:x}", settings[4].0);
            assert_eq!(p.pseudo, "m,a,s,p", "{name}");
            assert_eq!(p.summary(), "1:65536;6:262144;7:100;51:1;G|m,a,s,p");
            assert_eq!(p.class(), "m,a,s,p|G5");
        }
    }

    #[test]
    fn other_stacks_send_another_preface() {
        let curl = print("curl8.14");
        assert_eq!(
            curl.settings,
            Some(vec![(6, (1 << 62) - 1), (1, 0), (7, 0)])
        );
        assert_eq!(curl.pseudo, "m,s,a,p");
        assert_eq!(curl.class(), "m,s,a,p|nogrease3");
        assert_eq!(curl.summary(), "6:4611686018427387903;1:0;7:0|m,s,a,p");
        // quinn with h3 0.0.8 greases its SETTINGS; its order gives it away.
        let quinn = print("quinn0.11");
        let settings = quinn.settings.as_ref().unwrap();
        assert!(grease(settings[0].0));
        assert_eq!(settings[1..3], [(6, (1 << 62) - 1), (8, 0)]);
        assert_eq!(quinn.pseudo, "m,s,a,p");
        // quic-go: HEADERS only (its control stream was not captured).
        let quic_go = print("quic-go0.54");
        assert_eq!(quic_go.settings, None);
        assert_eq!(quic_go.pseudo, "a,m,p,s");
        assert_eq!(quic_go.summary(), "-|a,m,p,s");
        // curl_cffi's chrome142 profile: Chrome's order on nghttp3's SETTINGS.
        let cffi142 = print("curlcffi0163_chrome142");
        assert_eq!(
            cffi142.settings,
            Some(vec![(6, (1 << 62) - 1), (1, 0), (7, 0)])
        );
        assert_eq!(cffi142.pseudo, "m,a,s,p");
        // Its chrome146 profile copies Chrome's SETTINGS too (a recorded limit).
        let cffi146 = print("curlcffi0163_chrome146");
        assert_eq!(cffi146.class(), "m,a,s,p|G5");
    }

    fn block(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// A literal field line with a plain literal name and an empty value.
    fn literal(name: &[u8]) -> Vec<u8> {
        let mut out = if name.len() < 7 {
            vec![0x20 | name.len() as u8]
        } else {
            vec![0x27, name.len() as u8 - 7]
        };
        out.extend_from_slice(name);
        out.push(0x00);
        out
    }

    #[test]
    fn the_walk_reads_plain_literal_names_and_fails_open_on_anything_else() {
        let pseudo = |b: &[u8]| pseudo_order(b).unwrap_or_default();
        // Static entries 17 (GET), 0 (:authority), 23 (https), 1 (/).
        assert_eq!(pseudo(&hex::decode("0000d1c0d7c1").unwrap()), "m,a,s,p");
        let authority = literal(b":authority");
        assert_eq!(
            pseudo(&block(&[&[0, 0, 0xd1], &authority, &[0xd7, 0xc1]])),
            "m,a,s,p"
        );
        // Required Insert Count 2: dynamic table entries.
        assert_eq!(pseudo(&hex::decode("0200d110d7c1").unwrap()), "");
        // RIC 0 but a post-base :authority.
        assert_eq!(pseudo(&hex::decode("0000d110d7c1").unwrap()), "");
        // A dynamic indexed line and a dynamic name reference.
        assert_eq!(pseudo(&hex::decode("0000d180d7c1").unwrap()), "");
        assert_eq!(pseudo(&hex::decode("0000d14000d7c1").unwrap()), "");
        // A Huffman-coded literal name in second position.
        assert_eq!(
            pseudo(&block(&[
                &[0, 0, 0xd1, 0x2d],
                &[0xaa; 5],
                &[0x00, 0xd7, 0xc1]
            ])),
            ""
        );
        // :method twice.
        assert_eq!(pseudo(&hex::decode("0000d1d1d7c1").unwrap()), "");
        // A regular field (31, accept-encoding) before the fourth tag.
        assert_eq!(pseudo(&hex::decode("0000d1c0d7dfc1").unwrap()), "");
        assert_eq!(
            pseudo(&block(&[
                &[0, 0, 0xd1, 0xc0],
                &literal(b"accept"),
                &[0xd7, 0xc1]
            ])),
            ""
        );
        // Extended CONNECT's :protocol is not one of the four.
        assert_eq!(
            pseudo(&block(&[
                &[0, 0, 0xd1, 0xc0],
                &literal(b":protocol"),
                &[0xd7, 0xc1]
            ])),
            ""
        );
        // Three tags, then the section ends.
        assert_eq!(pseudo(&hex::decode("0000d1c0d7").unwrap()), "");
        // An integer past 63 bits, and a value longer than the section.
        assert_eq!(
            pseudo(&hex::decode("0000ffffffffffffffffffffff7f").unwrap()),
            ""
        );
        assert_eq!(pseudo(&hex::decode("0000d150ff8f7fd7c1").unwrap()), "");
    }

    #[test]
    fn every_truncated_fixture_parses_without_panicking() {
        for name in [
            "chrome120_headless_shell",
            "chrome155_headless_shell",
            "chrome155_full",
            "curl8.14",
            "curlcffi0163_chrome142",
            "curlcffi0163_chrome146",
            "quinn0.11",
        ] {
            let control = fixture(&format!("{name}_h3_control_stream"));
            let complete = settings(&control).unwrap();
            for n in 0..control.len() {
                let cut = settings(&control[..n]);
                assert!(
                    cut.is_none() || cut.as_ref() == Some(&complete),
                    "{name} {n}"
                );
            }
        }
        for name in CHROMES.into_iter().chain([
            "curl8.14",
            "curlcffi0163_chrome142",
            "quinn0.11",
            "quic-go0.54",
        ]) {
            let headers = fixture(&format!("{name}_h3_headers"));
            let complete = pseudo_order(&headers).unwrap();
            for n in 0..headers.len() {
                let cut = pseudo_order(&headers[..n]).unwrap_or_default();
                assert!(cut.is_empty() || cut == complete, "{name} {n}");
            }
        }
    }

    #[test]
    fn settings_need_a_complete_settings_frame_first() {
        let chrome = fixture("chrome155_full_h3_control_stream");
        assert_eq!(settings(&chrome[..2]), None);
        assert_eq!(settings(&chrome[1..]), None, "not a control stream");
        // A reserved frame type before SETTINGS (h3 rejects it too).
        let mut late = vec![0x00, 0x21, 0x00];
        late.extend_from_slice(&chrome[1..]);
        assert_eq!(settings(&late), None);
        // A pair cut inside a complete frame.
        assert_eq!(settings(&[0x00, 0x04, 0x03, 0x06, 0x80, 0x04]), None);
        // More than 16 pairs: the first 16 are kept.
        let mut many = vec![0x00, 0x04, 40];
        for id in 0..20u8 {
            many.extend_from_slice(&[0x10 + id, id]);
        }
        let kept = settings(&many).unwrap();
        assert_eq!(kept.len(), 16);
        assert_eq!(kept[15], (0x1f, 15));
        let print = H3Print {
            settings: Some(kept),
            pseudo: "m,a,s,p".into(),
        };
        assert_eq!(
            print.summary(),
            "16:0;17:1;18:2;19:3;20:4;21:5;22:6;23:7;…|m,a,s,p"
        );
        assert_eq!(H3Print::default().class(), "?|-");
        assert_eq!(H3Print::default().summary(), "-|");
    }

    #[test]
    fn grease_ids_follow_the_reserved_form() {
        for name in [
            "chrome120_headless_shell",
            "chrome155_headless_shell",
            "chrome155_full",
            "curlcffi0163_chrome146",
            "quinn0.11",
        ] {
            let control = fixture(&format!("{name}_h3_control_stream"));
            let ids: Vec<u64> = settings(&control).unwrap().iter().map(|p| p.0).collect();
            assert_eq!(ids.iter().filter(|&&id| grease(id)).count(), 1, "{name}");
        }
        // quiche's fallback when it draws no random id.
        assert!(grease(0x40));
        assert!(grease(0x21));
        for id in [0, 1, 6, 7, 8, 0x20, 0x33, 0x2b603742, 0x2b603743] {
            assert!(!grease(id), "{id:x}");
        }
    }

    /// A unidirectional stream as h3 reads it: in arbitrary pieces.
    fn feed_uni(tap: &H3Tap, bytes: &[u8], piece: usize) -> TapRecv<()> {
        let mut stream = TapRecv {
            inner: (),
            tap: Some(tap.clone()),
            buf: Vec::new(),
            control: false,
        };
        for chunk in bytes.chunks(piece) {
            stream.see(chunk);
        }
        stream
    }

    fn feed_bidi(tap: &H3Tap, bytes: &[u8], piece: usize) -> TapBidi<()> {
        let mut stream = TapBidi {
            inner: (),
            tap: Some(tap.clone()),
            buf: Vec::new(),
        };
        for chunk in bytes.chunks(piece) {
            stream.see(chunk);
        }
        stream
    }

    /// A request stream: one HEADERS frame around `payload`, then DATA.
    fn request(payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01];
        let len = payload.len();
        if len < 64 {
            out.push(len as u8);
        } else {
            out.extend_from_slice(&(0x4000 | len as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out.extend_from_slice(&[0x00, 0x02, b'{', b'}']);
        out
    }

    #[test]
    fn the_stream_taps_keep_the_control_stream_and_the_first_headers() {
        let tap = H3Tap::default();
        // QPACK encoder and decoder streams, and a reserved stream type.
        feed_uni(&tap, &[0x02], 1);
        feed_uni(&tap, &[0x03], 1);
        feed_uni(&tap, &hex::decode("4021aabb").unwrap(), 1);
        let control = fixture("chrome155_full_h3_control_stream");
        let stream = feed_uni(&tap, &control, 1);
        assert!(stream.tap.is_none(), "done once SETTINGS are complete");
        // A second control stream does not replace the first, even with its
        // type in a longer encoding split across reads.
        feed_uni(&tap, &fixture("curl8.14_h3_control_stream"), 7);
        let mut long_type = vec![0x40];
        long_type.extend_from_slice(&fixture("curl8.14_h3_control_stream"));
        feed_uni(&tap, &long_type, 1);

        let chrome = fixture("chrome155_full_h3_headers");
        let first = feed_bidi(&tap, &request(&chrome)[..20], 20);
        assert!(first.tap.is_some(), "HEADERS still incomplete");
        // The request whose HEADERS complete first is the preface.
        let second = feed_bidi(&tap, &request(&fixture("curl8.14_h3_headers")), 3);
        assert!(second.tap.is_none());
        let mut first = first;
        first.see(&request(&chrome)[20..]);
        assert!(first.tap.is_none(), "another stream's HEADERS came first");
        let print = tap.print().unwrap();
        assert_eq!(print.class(), "m,s,a,p|G5");

        // A reserved frame before HEADERS is skipped.
        let tap = H3Tap::default();
        let mut stream = vec![0x21, 0x01, 0xff];
        stream.extend_from_slice(&request(&chrome));
        feed_bidi(&tap, &stream, 5);
        assert_eq!(tap.print().unwrap().pseudo, "m,a,s,p");
        assert_eq!(tap.print().unwrap().settings, None);
    }

    #[test]
    fn the_taps_are_bounded() {
        // SETTINGS larger than the 512 bytes kept.
        let tap = H3Tap::default();
        let mut big = vec![0x00, 0x04, 0x42, 0x58]; // 600 bytes of pairs
        big.extend(std::iter::repeat_n([0x21u8, 0x00], 300).flatten());
        let stream = feed_uni(&tap, &big, 100);
        assert!(stream.tap.is_none() && stream.buf.is_empty());
        assert_eq!(tap.0.lock().unwrap().control.len(), CONTROL_BYTES);
        assert_eq!(tap.print().unwrap().settings, None);

        // HEADERS larger than 4 KiB are never kept.
        let tap = H3Tap::default();
        let mut huge = vec![0x01, 0x52, 0x08]; // 4616 bytes
        huge.extend(std::iter::repeat_n(0u8, 0x1208));
        let stream = feed_bidi(&tap, &huge, 1000);
        assert!(stream.tap.is_none() && stream.buf.is_empty());
        assert_eq!(tap.print().unwrap().pseudo, "");
    }

    /// A receive stream that hands out fixed chunks.
    struct Chunks(VecDeque<Bytes>);

    impl quic::RecvStream for Chunks {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
            Poll::Ready(Ok(self.0.pop_front()))
        }

        fn stop_sending(&mut self, _: u64) {}

        fn recv_id(&self) -> StreamId {
            StreamId::try_from(0).unwrap()
        }
    }

    #[test]
    fn h3_reads_exactly_what_the_client_sent() {
        let tap = H3Tap::default();
        let bytes = request(&fixture("chrome120_headless_shell_h3_headers"));
        let (a, b) = bytes.split_at(9);
        let mut stream = TapBidi {
            inner: Chunks(VecDeque::from([
                Bytes::copy_from_slice(a),
                Bytes::copy_from_slice(b),
            ])),
            tap: Some(tap.clone()),
            buf: Vec::new(),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut read = Vec::new();
        while let Poll::Ready(Ok(Some(chunk))) = quic::RecvStream::poll_data(&mut stream, &mut cx) {
            read.extend_from_slice(&chunk);
        }
        assert_eq!(read, bytes);
        assert_eq!(tap.print().unwrap().pseudo, "m,a,s,p");
    }
}
