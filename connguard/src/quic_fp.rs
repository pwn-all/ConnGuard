//! Passive QUIC Initial fingerprint (JA4q).
//!
//! A QUIC `Initial` packet's payload is "encrypted", but with **deterministic**
//! keys derived from the client's Destination Connection ID and a fixed,
//! published salt (RFC 9001 §5.2) — so a passive observer can decrypt it
//! without any secret. The client Initial is captured off UDP/443, its keys
//! derived, header protection removed, the payload AEAD-decrypted and the
//! CRYPTO frames reassembled into the TLS ClientHello, which gives a **JA4q**
//! (`q` transport prefix) using the same engine as the TCP path
//! ([`crate::tls_fp`]).
//!
//! Scope: QUIC v1 and drafts 29-34 (every version quinn completes), and v2.
//! Cross-packet CRYPTO reassembly is performed by the sniffer; malformed or
//! unauthenticated Initials fail open.

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hmac::{Hmac, Mac};
use sha2::Sha256;

/// QUIC v1 initial salt (RFC 9001 §5.2).
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC v2 initial salt (RFC 9369 §3.2).
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Initial salt of drafts 29-32 (draft-ietf-quic-tls-29 §5.2); drafts 33 and
/// 34 already use v1's.
const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// A pre-RFC draft version quinn still completes (draft 29 to 34). No browser
/// connects on one: Chrome's drafts spoke ALPN `h3-29`, which the listener does
/// not offer.
pub fn is_draft(version: u32) -> bool {
    (0xff00_001d..=0xff00_0022).contains(&version)
}

/// Drafts 29 to 32: their own Initial salt, and the transport parameters
/// under the draft extension codepoint 0xffa5 (rustls' `Version::V1Draft`).
/// Drafts 33 and 34 are v1 on the wire.
pub fn is_draft_29_to_32(version: u32) -> bool {
    (0xff00_001d..=0xff00_0020).contains(&version)
}

type HmacSha256 = Hmac<Sha256>;

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(salt).expect("hmac key");
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand-Label per RFC 8446 with the "tls13 " prefix (RFC 9001 uses it).
fn hkdf_expand_label(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full_label.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context

    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret).expect("hmac key");
        mac.update(&t);
        mac.update(&info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Derive (key, iv, hp) for the **client** side of a QUIC v1 Initial from the DCID.
#[cfg(test)]
fn derive_client_initial(dcid: &[u8]) -> ([u8; 16], [u8; 12], [u8; 16]) {
    derive_client_initial_for(QUIC_V1, dcid).expect("v1 is supported")
}

/// Initial keys of every version quinn completes, and of v2; the version
/// split is quinn-proto's (`interpret_version`). `None` for any other version.
fn derive_client_initial_for(version: u32, dcid: &[u8]) -> Option<([u8; 16], [u8; 12], [u8; 16])> {
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_V2 => (&QUIC_V2_SALT, "quicv2 key", "quicv2 iv", "quicv2 hp"),
        v if is_draft_29_to_32(v) => (&QUIC_DRAFT29_SALT, "quic key", "quic iv", "quic hp"),
        v if v == QUIC_V1 || is_draft(v) => (&QUIC_V1_SALT, "quic key", "quic iv", "quic hp"),
        _ => return None,
    };
    let initial_secret = hkdf_extract(salt, dcid);
    let client_secret = hkdf_expand_label(&initial_secret, "client in", 32);
    let key = hkdf_expand_label(&client_secret, key_label, 16);
    let iv = hkdf_expand_label(&client_secret, iv_label, 12);
    let hp = hkdf_expand_label(&client_secret, hp_label, 16);
    let mut k = [0u8; 16];
    let mut i = [0u8; 12];
    let mut h = [0u8; 16];
    k.copy_from_slice(&key);
    i.copy_from_slice(&iv);
    h.copy_from_slice(&hp);
    Some((k, i, h))
}

#[derive(Debug, Clone)]
pub struct InitialPacket {
    pub frames: Vec<u8>,
    pub version: u32,
    /// The Destination Connection ID the client chose: with the version, it
    /// names the connection the Initial belongs to.
    pub dcid: Vec<u8>,
    pub datagram_len: usize,
    pub dcid_len: u8,
    pub scid_len: u8,
    #[allow(dead_code)]
    pub token_len: usize,
    pub packet_number_len: u8,
    /// Its packet number. The AEAD nonce carries the full number, so a
    /// decrypted Initial's is exact even though only its low bytes are sent.
    pub packet_number: u64,
    /// Bytes of the UDP payload this Initial occupies: its header and what its
    /// Length field covers.
    pub packet_len: usize,
}

/// AES-128-ECB encrypt one 16-byte block (the header-protection sample → mask).
fn aes_ecb_block(key: &[u8; 16], block: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut b = [0u8; 16];
    b.copy_from_slice(&block[..16]);
    cipher.encrypt_block((&mut b).into());
    b
}

/// QUIC variable-length integer (RFC 9000 §16).
pub(crate) fn read_varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    let len = 1usize << (first >> 6);
    if *pos + len > b.len() {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for i in 1..len {
        v = (v << 8) | b[*pos + i] as u64;
    }
    *pos += len;
    Some(v)
}

/// The structural features of a client's QUIC transport parameters that tell
/// stacks apart, as presence bits. Ids, values and order are not kept: they
/// randomize per connection or change between builds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicTps {
    /// A reserved parameter id (`31 * N + 27`, RFC 9000 §18.1).
    pub grease: bool,
    /// A `version_information` parameter (RFC 9368).
    pub version_info: bool,
    /// A reserved version (`0x?a?a?a?a`, RFC 9000 §15) among its available
    /// versions: quiche greases the list with one. `None` when the list is
    /// malformed (empty, or not whole versions): unknown, not absent.
    pub reserved_version: Option<bool>,
}

impl QuicTps {
    /// `g1v1r1`: GREASE parameter, version list, reserved version in it
    /// (`r?` for a malformed list).
    pub fn summary(&self) -> String {
        format!(
            "g{}v{}r{}",
            u8::from(self.grease),
            u8::from(self.version_info),
            match self.reserved_version {
                Some(true) => "1",
                Some(false) => "0",
                None => "?",
            }
        )
    }
}

/// Parse the `quic_transport_parameters` extension body (id/length/value
/// varints). `None` when any parameter runs past the end.
pub fn parse_transport_parameters(b: &[u8]) -> Option<QuicTps> {
    let mut pos = 0;
    let mut grease = false;
    // `version_information` under the RFC 9368 codepoint, else under
    // 0xff73db, the draft one Chrome sent up to 131.
    let (mut rfc, mut draft) = (None, None);
    while pos < b.len() {
        let id = read_varint(b, &mut pos)?;
        let len = read_varint(b, &mut pos)? as usize;
        let value = b.get(pos..pos.checked_add(len)?)?;
        pos += len;
        if id >= 27 && (id - 27) % 31 == 0 {
            grease = true;
        }
        match id {
            0x11 => {
                rfc.get_or_insert(value);
            }
            0xff73db => {
                draft.get_or_insert(value);
            }
            _ => {}
        }
    }
    let list = rfc.or(draft);
    // The first version is the chosen one, the rest the available ones.
    let reserved =
        |c: &[u8]| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) & 0x0f0f_0f0f == 0x0a0a_0a0a;
    let reserved_version = match list {
        None => Some(false),
        Some(v) if v.is_empty() || !v.len().is_multiple_of(4) => None,
        Some(v) => Some(v[4..].chunks_exact(4).any(reserved)),
    };
    Some(QuicTps {
        grease,
        version_info: list.is_some(),
        reserved_version,
    })
}

/// Decrypt a QUIC client `Initial` packet (v1 and drafts 29-34, every version
/// quinn completes, and v2), returning the plaintext frame bytes. `None` for
/// non-Initial / other version / malformed / authentication failure (the GCM
/// tag check means a wrong derivation can never yield bogus plaintext).
pub fn decrypt_initial(pkt: &[u8]) -> Option<Vec<u8>> {
    decrypt_initial_detailed(pkt).map(|p| p.frames)
}

/// The long-header type bits of an Initial in `version`, for the versions
/// whose Initials decrypt. v2 deliberately remaps the type: Initial is 01
/// rather than v1's 00 (01 is v1's 0-RTT, 00 v2's Retry).
fn initial_type(version: u32) -> Option<u8> {
    match version {
        QUIC_V2 => Some(0x10),
        v if v == QUIC_V1 || is_draft(v) => Some(0x00),
        _ => None,
    }
}

/// A long-header first byte whose packet type is Initial for `version`.
pub fn is_initial_type(version: u32, b0: u8) -> bool {
    initial_type(version) == Some(b0 & 0x30)
}

/// A long-header packet's layout, read without keys.
struct LongHeader<'a> {
    b0: u8,
    version: u32,
    dcid: &'a [u8],
    scid_len: usize,
    token_len: usize,
    pn_offset: usize,
    /// Its header and what its Length field covers.
    len: usize,
}

/// The long header at the start of `pkt`, for the versions whose packet types
/// are known (v1, drafts 29-34, v2). `None` for a short header, any other
/// version, a Retry (no Length field to skip it by), an Initial too short to
/// sample for header protection, or a header or Length past the end.
fn long_header(pkt: &[u8]) -> Option<LongHeader<'_>> {
    let b0 = *pkt.first()?;
    if (b0 & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(pkt.get(1..5)?.try_into().ok()?);
    let initial = initial_type(version)?;
    // Retry is v1's type 11 and v2's 00.
    let retry = if version == QUIC_V2 { 0x00 } else { 0x30 };
    if (b0 & 0x30) == retry {
        return None;
    }
    let mut pos = 5;
    let dcid_len = *pkt.get(pos)? as usize;
    pos += 1;
    let dcid = pkt.get(pos..pos + dcid_len)?;
    pos += dcid_len;
    let scid_len = *pkt.get(pos)? as usize;
    pos += 1 + scid_len; // skip SCID
    // Only an Initial carries a token.
    let mut token_len = 0;
    if (b0 & 0x30) == initial {
        token_len = read_varint(pkt, &mut pos)? as usize;
        pos = pos.checked_add(token_len)?;
    }
    let length = read_varint(pkt, &mut pos)? as usize; // packet number + payload (incl. tag)
    if (b0 & 0x30) == initial && length < 20 {
        return None;
    }
    let len = pos.checked_add(length).filter(|&end| end <= pkt.len())?;
    Some(LongHeader {
        b0,
        version,
        dcid,
        scid_len,
        token_len,
        pn_offset: pos,
        len,
    })
}

/// Remove header protection from the Initial `h` describes at the start of
/// `pkt` and AEAD-decrypt it with its connection's `keys`. `datagram_len`:
/// the UDP payload it arrived in.
fn open_initial(
    pkt: &[u8],
    h: &LongHeader,
    (key, iv, hp): &([u8; 16], [u8; 12], [u8; 16]),
    datagram_len: usize,
) -> Option<InitialPacket> {
    let pn_offset = h.pn_offset;
    // Header protection: sample the 16 bytes at pn_offset+4 (assumes ≤4-byte PN).
    let sample = pkt.get(pn_offset + 4..pn_offset + 4 + 16)?;
    let mask = aes_ecb_block(hp, sample);
    let b0_dp = h.b0 ^ (mask[0] & 0x0f);
    let pn_len = ((b0_dp & 0x03) + 1) as usize;

    // Reconstruct the deprotected header (AEAD AAD) and the packet number.
    let mut header = pkt[..pn_offset + pn_len].to_vec();
    header[0] = b0_dp;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let pb = pkt[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = pb;
        pn = (pn << 8) | pb as u64;
    }

    // Nonce = iv XOR (packet number, left-padded to 12 bytes).
    let mut nonce = *iv;
    let pn_be = pn.to_be_bytes(); // 8 bytes
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let ct = pkt.get(pn_offset + pn_len..h.len)?;
    let cipher = Aes128Gcm::new_from_slice(key).ok()?;
    let r = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: ct,
                aad: &header,
            },
        )
        .ok();
    // Evaluate the env gate once, not per packet (this is the decrypt hot path).
    static QUIC_DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *QUIC_DEBUG.get_or_init(|| std::env::var_os("QUIC_DEBUG").is_some()) {
        eprintln!(
            "QUIC dbg: dcid={} pn_off={} length={} pn_len={} b0_dp={:02x} ct_len={} decrypt_ok={}",
            hex::encode(h.dcid),
            pn_offset,
            h.len - pn_offset,
            pn_len,
            b0_dp,
            ct.len(),
            r.is_some()
        );
    }
    r.map(|frames| InitialPacket {
        frames,
        version: h.version,
        dcid: h.dcid.to_vec(),
        datagram_len,
        dcid_len: h.dcid.len() as u8,
        scid_len: h.scid_len as u8,
        token_len: h.token_len,
        packet_number_len: pn_len as u8,
        packet_number: pn,
        packet_len: h.len,
    })
}

pub fn decrypt_initial_detailed(pkt: &[u8]) -> Option<InitialPacket> {
    let h = long_header(pkt)?;
    // Reject Retry/Handshake/0-RTT before key derivation.
    if !is_initial_type(h.version, h.b0) {
        return None;
    }
    let keys = derive_client_initial_for(h.version, h.dcid)?;
    open_initial(pkt, &h, &keys, pkt.len())
}

/// Initials, and long-header packets in all, read from one UDP payload. A
/// GRO-merged first flight holds two or three (the 4028-byte snaplen cuts a
/// longer payload), and each Initial costs an AEAD decryption a crafted
/// payload could otherwise multiply.
const WALK_MAX_INITIALS: usize = 4;
const WALK_MAX_PACKETS: usize = 8;

/// The Initials of one connection in a UDP payload, in order.
pub struct InitialWalk {
    pub initials: Vec<InitialPacket>,
    /// Another Initial of the first one's connection follows it: UDP GRO
    /// merged datagrams of one first flight.
    pub merged: bool,
}

/// Decrypt the Initial at the start of a UDP payload, then every later Initial
/// of its connection (same version and DCID) the payload holds: UDP GRO on the
/// socket merges the datagrams of a first flight. Chrome pads inside its
/// packets, so the next one starts where the last ends; Firefox pads each
/// datagram with zeros outside its packets, which are skipped, and 0-RTT or
/// Handshake packets are skipped by their Length. The walk stops at the first
/// packet it cannot read, a Retry, another version or DCID, an Initial that
/// does not decrypt, or a limit; the Initials before it stay read. `None` when
/// the first packet is not a decryptable Initial.
pub fn walk_initials(payload: &[u8]) -> Option<InitialWalk> {
    let h = long_header(payload)?;
    if !is_initial_type(h.version, h.b0) {
        return None;
    }
    // Every Initial read below has this version and DCID, so these keys.
    let keys = derive_client_initial_for(h.version, h.dcid)?;
    let first = open_initial(payload, &h, &keys, payload.len())?;
    let mut at = first.packet_len;
    let mut walk = InitialWalk {
        initials: vec![first],
        merged: false,
    };
    for _ in 1..WALK_MAX_PACKETS {
        at += payload[at..].iter().take_while(|&&b| b == 0).count();
        let rest = &payload[at..];
        let Some(h) = long_header(rest) else {
            break;
        };
        let first = &walk.initials[0];
        if h.version != first.version || h.dcid != first.dcid {
            break;
        }
        if is_initial_type(h.version, h.b0) {
            walk.merged = true;
            if walk.initials.len() == WALK_MAX_INITIALS {
                break;
            }
            let Some(initial) = open_initial(rest, &h, &keys, payload.len()) else {
                break;
            };
            walk.initials.push(initial);
        }
        at += h.len;
    }
    Some(walk)
}

/// Extract CRYPTO `(offset, data)` chunks from a decrypted Initial's frames
/// (skipping PADDING/PING/ACK). `None` on a malformed frame.
pub fn extract_crypto(frames: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut pos = 0;
    while pos < frames.len() {
        let ftype = frames[pos];
        match ftype {
            0x00 | 0x01 => pos += 1, // PADDING / PING
            0x02 | 0x03 => {
                // ACK
                pos += 1;
                read_varint(frames, &mut pos)?; // largest
                read_varint(frames, &mut pos)?; // delay
                let count = read_varint(frames, &mut pos)?;
                read_varint(frames, &mut pos)?; // first range
                for _ in 0..count {
                    read_varint(frames, &mut pos)?; // gap
                    read_varint(frames, &mut pos)?; // ack range
                }
                if ftype == 0x03 {
                    read_varint(frames, &mut pos)?; // ECT0
                    read_varint(frames, &mut pos)?; // ECT1
                    read_varint(frames, &mut pos)?; // ECN-CE
                }
            }
            0x06 => {
                // CRYPTO: offset(varint) length(varint) data
                pos += 1;
                let offset = read_varint(frames, &mut pos)?;
                let len = read_varint(frames, &mut pos)? as usize;
                let data = frames.get(pos..pos + len)?.to_vec();
                pos += len;
                if !data.is_empty() {
                    chunks.push((offset, data));
                }
            }
            _ => return None, // unexpected frame type in an Initial
        }
    }
    Some(chunks)
}

/// Assemble CRYPTO chunks (possibly from several Initials) into the contiguous
/// handshake-byte prefix starting at offset 0. Returns whatever contiguous
/// prefix exists (caller checks completeness against the handshake length).
/// Retransmitted bytes must repeat what is already there: `None` when two
/// chunks disagree, so a sender cannot pick which ClientHello is fingerprinted
/// (the TCP reassembler rejects conflicting overlaps the same way).
pub fn assemble_contiguous(chunks: &[(u64, Vec<u8>)]) -> Option<Vec<u8>> {
    let mut sorted: Vec<&(u64, Vec<u8>)> = chunks.iter().collect();
    sorted.sort_by_key(|c| c.0);
    let mut buf: Vec<u8> = Vec::new();
    for (off, data) in sorted {
        let off = *off as usize;
        if off > buf.len() {
            break; // gap — stop at the contiguous prefix
        }
        let overlap = (buf.len() - off).min(data.len());
        if buf[off..off + overlap] != data[..overlap] {
            return None;
        }
        buf.extend_from_slice(&data[overlap..]);
    }
    Some(buf)
}

/// Total handshake length (4-byte header + body) from the ClientHello prefix, if
/// the 4-byte handshake header is present.
pub fn handshake_total_len(hs: &[u8]) -> Option<usize> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    Some(4 + (((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize))
}

/// JA4q, its raw form and the parsed hello, from a complete reassembled
/// handshake (ClientHello).
pub fn ja4q_from_handshake(
    hs: &[u8],
) -> Option<(String, Option<String>, crate::tls_fp::ClientHello)> {
    let ch = crate::tls_fp::parse_handshake_clienthello(hs)?;
    let (ja4, ja4_r) = crate::tls_fp::ja4_proto(&ch, 'q');
    Some((ja4, ja4_r, ch))
}

/// Compute JA4q (+ raw form, + GREASE flag) from a captured QUIC client Initial
/// UDP payload. `None` if it isn't a decryptable single-packet Initial (v1,
/// drafts 29-34 or v2). Single-Initial-packet convenience: decrypt one Initial
/// and compute JA4q iff the ClientHello fits entirely in this packet. For
/// ClientHellos that span multiple Initials (curl --http3, PQ Chrome), the
/// sniffer accumulates CRYPTO chunks across packets via [`extract_crypto`] +
/// [`assemble_contiguous`], and does not call this helper.
#[allow(dead_code)]
pub fn ja4q_from_initial(udp_payload: &[u8]) -> Option<(String, Option<String>, bool)> {
    let frames = decrypt_initial(udp_payload)?;
    let chunks = extract_crypto(&frames)?;
    let hs = assemble_contiguous(&chunks)?;
    let need = handshake_total_len(&hs)?;
    if hs.len() < need {
        return None; // spans multiple Initials — handled by the sniffer
    }
    let (ja4, ja4_r, ch) = ja4q_from_handshake(&hs[..need])?;
    Some((ja4, ja4_r, ch.has_grease))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // RFC 9001 Appendix A.1 derivation, independently reproduced with a Python
    // stdlib reference (whose iv/hp match the RFC text verbatim).
    #[test]
    fn rfc9001_key_derivation() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let (key, iv, hp) = derive_client_initial(&dcid);
        assert_eq!(hex::encode(key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn rfc9001_initial_secret() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let initial = hkdf_extract(&QUIC_V1_SALT, &dcid);
        let cis = hkdf_expand_label(&initial, "client in", 32);
        assert_eq!(
            hex::encode(cis),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
    }

    #[test]
    fn rfc9369_v2_client_key_derivation() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let (key, iv, hp) = derive_client_initial_for(QUIC_V2, &dcid).unwrap();
        assert_eq!(hex::encode(key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex::encode(iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex::encode(hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    }

    // draft-ietf-quic-tls-29 Appendix A.1, recomputed with a Python HKDF.
    #[test]
    fn draft29_client_key_derivation() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let (key, iv, hp) = derive_client_initial_for(0xff00_001d, &dcid).unwrap();
        assert_eq!(hex::encode(key), "175257a31eb09dea9366d8bb79ad80ba");
        assert_eq!(hex::encode(iv), "6b26114b9cba2b63a9e8dd4f");
        assert_eq!(hex::encode(hp), "9ddd12c994c0698b89374a9c077a3077");
        // Drafts 33 and 34 already took v1's salt.
        assert_eq!(
            derive_client_initial_for(0xff00_0022, &dcid),
            Some(derive_client_initial(&dcid))
        );
        // Before draft 29, the v2 neighbour and a reserved version: unknown.
        for version in [0xff00_001c, 0x6b33_43ce, 0x1a2a_3a4a] {
            assert_eq!(
                derive_client_initial_for(version, &dcid),
                None,
                "{version:x}"
            );
        }
    }

    /// quinn's own client, on each version family it speaks, against a bare
    /// UDP socket: its first datagram decrypts here.
    #[tokio::test]
    async fn quinn_draft_initials_decrypt() {
        let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic =
            std::sync::Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap());
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        for version in [0xff00_001d, 0xff00_0020, 0xff00_0022, QUIC_V1] {
            // A socket per connection: the previous one's later datagrams go
            // to its own.
            let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut config = quinn::ClientConfig::new(quic.clone());
            config.version(version);
            let _connecting = endpoint
                .connect_with(config, sink.local_addr().unwrap(), "localhost")
                .unwrap();
            let mut buf = vec![0u8; 2048];
            let (n, _) =
                tokio::time::timeout(std::time::Duration::from_secs(5), sink.recv_from(&mut buf))
                    .await
                    .expect("quinn sent an Initial")
                    .unwrap();
            let initial = decrypt_initial_detailed(&buf[..n]).expect("decrypts");
            assert_eq!(initial.version, version);
            let chunks = extract_crypto(&initial.frames).unwrap();
            assert!(chunks.iter().any(|(offset, _)| *offset == 0), "{version:x}");
            // quinn numbers its first packet 0 (Chromium's quiche: 1).
            assert_eq!(initial.packet_number, 0, "{version:x}");
        }
    }

    /// The packet numbers of first flights as captured: quiche starts at 1,
    /// ngtcp2 (curl_cffi) and quic-go at 0, neqo elsewhere.
    #[test]
    fn a_first_flight_s_packet_numbers_are_read() {
        let numbers = |datagrams: &[Vec<u8>]| -> Vec<u64> {
            datagrams
                .iter()
                .flat_map(|d| walk_initials(d).unwrap().initials)
                .map(|i| i.packet_number)
                .collect()
        };
        assert_eq!(numbers(&chrome155_initials()), [1, 2]);
        let cffi = fixture_lines("curlcffi0163_chrome150_quic_initials.hex");
        assert_eq!(numbers(&cffi), [0, 1]);
        assert_eq!(
            numbers(&[quic_go_v2_datagram(1), quic_go_v2_datagram(2)]),
            [0, 1]
        );
        let firefox = &fixture_lines("firefox158_quic_gso_first_flight.hex")[0];
        assert_eq!(
            numbers(&[firefox[..1252].to_vec(), firefox[1252..].to_vec()]),
            [23, 24]
        );
        // A 2-byte number sealed in the nonce whole.
        let dcid = [7u8; 8];
        let sealed = seal_initial(QUIC_V1, &dcid, 0x0100, &[0x01, 0x00]);
        assert_eq!(
            decrypt_initial_detailed(&sealed).unwrap().packet_number,
            256
        );
    }

    fn quic_go_v2_datagram(n: u8) -> Vec<u8> {
        let path = match n {
            1 => "quic-go0.54_v2_initial_datagram.hex",
            _ => "quic-go0.54_v2_initial_datagram2.hex",
        };
        let path = format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
        hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
    }

    #[test]
    fn quic_go_v2_initials_decrypt() {
        let first = decrypt_initial_detailed(&quic_go_v2_datagram(1)).unwrap();
        assert_eq!(first.version, QUIC_V2);
        assert_eq!((first.dcid_len, first.scid_len), (8, 0));
        assert_eq!(first.dcid.len(), 8);
        assert_eq!((first.packet_number_len, first.datagram_len), (2, 1280));
        let mut chunks = extract_crypto(&first.frames).unwrap();
        let shape = |c: &[(u64, Vec<u8>)]| c.iter().map(|(o, d)| (*o, d.len())).collect::<Vec<_>>();
        assert_eq!(shape(&chunks), [(75, 1168), (0, 67)]);
        let prefix = assemble_contiguous(&chunks).unwrap();
        assert_eq!(prefix.len(), 67);
        assert_eq!(handshake_total_len(&prefix), Some(1485));

        let second = decrypt_initial_detailed(&quic_go_v2_datagram(2)).unwrap();
        assert_eq!(second.dcid, first.dcid);
        let more = extract_crypto(&second.frames).unwrap();
        assert_eq!(shape(&more), [(67, 8), (1243, 242)]);
        chunks.extend(more);
        let hello = assemble_contiguous(&chunks).unwrap();
        assert_eq!(hello.len(), 1485);
        let (ja4, ..) = ja4q_from_handshake(&hello).unwrap();
        assert_eq!(ja4, "q13d0312h3_55b375c5d22e_c183556c78e2");
    }

    #[test]
    fn v2_packet_relabelled_as_v1_is_rejected() {
        let pkt = quic_go_v2_datagram(1);
        assert_eq!(pkt[0], 0xda);
        // v2's Initial type bits are v1's 0-RTT.
        let mut v1 = pkt.clone();
        v1[1..5].copy_from_slice(&QUIC_V1.to_be_bytes());
        assert!(decrypt_initial_detailed(&v1).is_none());
        // With v1's Initial type it reaches the AEAD, whose tag the v1 salt fails.
        v1[0] &= !0x30;
        assert_eq!(v1[0], 0xca);
        assert!(decrypt_initial_detailed(&v1).is_none());
        // v2 with type bits 00 is a Retry.
        let mut retry = pkt;
        retry[0] &= !0x30;
        assert!(decrypt_initial_detailed(&retry).is_none());
    }

    #[test]
    fn rejects_non_initial() {
        // Short-header / 1-RTT packet (bit7=0) is not an Initial.
        assert!(decrypt_initial(&[0x40, 0, 0, 0, 0, 0, 0, 0]).is_none());
        // Long header but wrong version.
        assert!(decrypt_initial(&[0xc0, 0, 0, 0, 9, 0, 0, 0]).is_none());
        assert!(ja4q_from_initial(&[0u8; 4]).is_none());
    }

    fn fixture_lines(name: &str) -> Vec<Vec<u8>> {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| hex::decode(l.trim()).unwrap())
            .collect()
    }

    /// Chrome 155's first flight: two 1250-byte datagrams.
    fn chrome155_initials() -> [Vec<u8>; 2] {
        fixture_lines("chrome155_quic_initials.hex")
            .try_into()
            .unwrap()
    }

    /// A client Initial of `dcid` (no SCID, no token) with packet number `pn`
    /// carrying `frames` (at least 2 bytes), sealed as a client seals it.
    fn seal_initial(version: u32, dcid: &[u8], pn: u16, frames: &[u8]) -> Vec<u8> {
        let (key, iv, hp) = derive_client_initial_for(version, dcid).unwrap();
        // A two-byte packet number.
        let mut pkt = vec![0xc1 | initial_type(version).unwrap()];
        pkt.extend_from_slice(&version.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.extend_from_slice(&[0, 0]); // SCID and token lengths
        pkt.extend_from_slice(&(0x4000 | (2 + frames.len() + 16) as u16).to_be_bytes());
        let pn_offset = pkt.len();
        pkt.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = iv;
        for (n, b) in nonce[4..].iter_mut().zip(u64::from(pn).to_be_bytes()) {
            *n ^= b;
        }
        let ct = Aes128Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: frames,
                    aad: &pkt,
                },
            )
            .unwrap();
        pkt.extend_from_slice(&ct);
        let mask = aes_ecb_block(&hp, &pkt[pn_offset + 4..pn_offset + 20]);
        pkt[0] ^= mask[0] & 0x0f;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    /// A datagram holding one client Initial, sent again as packet `pn`: the
    /// same frames, resealed (no SCID), zero-padded back to its size.
    pub(crate) fn renumbered(datagram: &[u8], pn: u16) -> Vec<u8> {
        let walk = walk_initials(datagram).unwrap();
        let [initial] = &walk.initials[..] else {
            panic!("one Initial per datagram");
        };
        let mut out = seal_initial(initial.version, &initial.dcid, pn, &initial.frames);
        out.resize(out.len().max(datagram.len()), 0);
        out
    }

    /// A long-header packet of `dcid` (first byte `b0`, no SCID) followed by
    /// a two-byte Length and `len` opaque bytes: the walk skips a 0-RTT or
    /// Handshake packet by it, without keys. A Retry has no Length field, so
    /// read as one these bytes would skip it exactly.
    fn long_packet(b0: u8, version: u32, dcid: &[u8], len: usize) -> Vec<u8> {
        let mut pkt = vec![b0];
        pkt.extend_from_slice(&version.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.push(0); // SCID length
        pkt.extend_from_slice(&(0x4000 | len as u16).to_be_bytes());
        pkt.resize(pkt.len() + len, 0x5a);
        pkt
    }

    /// UDP payloads that start with Chrome 155's first Initial and hide its
    /// second where the walk must not read it, with whether a second Initial
    /// of the connection was found (the payload counts as merged).
    pub(crate) fn hostile_merged_payloads() -> Vec<(&'static str, Vec<u8>, bool)> {
        let [c1, c2] = chrome155_initials();
        let dcid = decrypt_initial_detailed(&c1).unwrap().dcid;
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = c2.clone();
            f(&mut p);
            p
        };
        let version = |v: u32| edit(&|p| p[1..5].copy_from_slice(&v.to_be_bytes()));
        // 0x44d0 (1232) at bytes 16-17 is the Length.
        let short = edit(&|p| {
            p[16..18].copy_from_slice(&[0x40, 19]);
            p.truncate(18 + 19);
        });
        let then_c2 = |bad: Vec<u8>| [bad, c2.clone()].concat();
        [
            ("five Initials", then_c2(c1.repeat(3)), true),
            (
                "nine packets",
                then_c2(long_packet(0xd1, QUIC_V1, &dcid, 40).repeat(7)),
                false,
            ),
            ("garbage", then_c2(vec![0xff; 600]), false),
            ("short header", then_c2(vec![0x40; 600]), false),
            ("other DCID", then_c2(edit(&|p| p[6] ^= 1)), false),
            ("draft version", then_c2(version(0xff00_001d)), false),
            ("v2", then_c2(version(QUIC_V2)), false),
            ("unknown version", then_c2(version(0x1a2a_3a4a)), false),
            (
                "Retry",
                then_c2(long_packet(0xf0, QUIC_V1, &dcid, 40)),
                false,
            ),
            ("Initial shorter than a sample", then_c2(short), false),
            ("tampered", then_c2(edit(&|p| p[600] ^= 1)), true),
            // A cut packet ends the payload.
            ("Length past the end", edit(&|p| p.truncate(1000)), false),
            ("cut header", edit(&|p| p.truncate(15)), false),
        ]
        .into_iter()
        .map(|(name, rest, merged)| (name, [c1.clone(), rest].concat(), merged))
        .collect()
    }

    #[test]
    fn a_gro_merged_first_flight_is_walked_like_its_datagrams() {
        let firefox = &fixture_lines("firefox158_quic_gso_first_flight.hex")[0];
        let flights = [
            chrome155_initials().to_vec(),
            vec![firefox[..1252].to_vec(), firefox[1252..].to_vec()],
            vec![quic_go_v2_datagram(1), quic_go_v2_datagram(2)],
        ];
        for datagrams in flights {
            let payload = datagrams.concat();
            let walk = walk_initials(&payload).unwrap();
            assert!(walk.merged);
            assert_eq!(walk.initials.len(), 2);
            for (initial, datagram) in walk.initials.iter().zip(&datagrams) {
                assert_eq!(initial.frames, decrypt_initial(datagram).unwrap());
                // The whole payload's length: GRO hid the datagrams' own.
                assert_eq!(initial.datagram_len, payload.len());
            }
            let alone = walk_initials(&datagrams[0]).unwrap();
            assert!(!alone.merged);
            assert_eq!(alone.initials.len(), 1);
        }
    }

    #[test]
    fn the_walk_reads_at_most_four_initials_and_eight_packets() {
        let [c1, c2] = chrome155_initials();
        let dcid = decrypt_initial_detailed(&c1).unwrap().dcid;
        let walk = walk_initials(&[c1.repeat(4), c2.clone()].concat()).unwrap();
        assert!(walk.merged);
        assert_eq!(walk.initials.len(), 4);
        // 0-RTT packets are skipped by their Length: the eighth packet is
        // read, the ninth is not.
        let rtt = long_packet(0xd1, QUIC_V1, &dcid, 40);
        let with = |n| [c1.clone(), rtt.repeat(n), c2.clone()].concat();
        let walk = walk_initials(&with(6)).unwrap();
        assert_eq!(walk.initials.len(), 2);
        assert_eq!(walk.initials[1].frames, decrypt_initial(&c2).unwrap());
        let walk = walk_initials(&with(7)).unwrap();
        assert_eq!((walk.initials.len(), walk.merged), (1, false));
    }

    #[test]
    fn the_walk_stops_at_the_first_packet_it_cannot_read() {
        let first = decrypt_initial(&chrome155_initials()[0]).unwrap();
        for (name, payload, merged) in hostile_merged_payloads() {
            let walk = walk_initials(&payload).expect(name);
            assert!(walk.initials.iter().all(|i| i.frames == first), "{name}");
            assert_eq!(walk.merged, merged, "{name}");
        }
    }

    /// v1 and the drafts number 0-RTT 01, Handshake 10 and Retry 11; v2
    /// numbers them 10, 11 and 00. Between a first flight's two Initials, a
    /// 0-RTT or Handshake packet is skipped and a Retry stops the walk.
    #[test]
    fn the_walk_skips_0rtt_and_handshake_and_stops_at_retry_by_version() {
        let [c1, c2] = chrome155_initials();
        let cases = [
            (QUIC_V1, [c1, c2], [(0x10, 2), (0x20, 2), (0x30, 1)]),
            (
                QUIC_V2,
                [quic_go_v2_datagram(1), quic_go_v2_datagram(2)],
                [(0x20, 2), (0x30, 2), (0x00, 1)],
            ),
        ];
        for (version, [first, second], types) in cases {
            let dcid = decrypt_initial_detailed(&first).unwrap().dcid;
            for (bits, n) in types {
                let between = long_packet(0xc0 | bits, version, &dcid, 40);
                let payload = [first.clone(), between, second.clone()].concat();
                let walk = walk_initials(&payload).unwrap();
                let case = format!("{version:x} {bits:02x}");
                assert_eq!((walk.initials.len(), walk.merged), (n, n == 2), "{case}");
                for (initial, datagram) in walk.initials.iter().zip([&first, &second]) {
                    assert_eq!(initial.frames, decrypt_initial(datagram).unwrap(), "{case}");
                }
            }
        }
    }

    /// An Initial of `first`'s connection carrying a PING and PADDING only.
    pub(crate) fn padding_initial(first: &[u8]) -> Vec<u8> {
        let first = decrypt_initial_detailed(first).unwrap();
        let mut ping = vec![0x01];
        ping.resize(100, 0x00);
        let padding = seal_initial(first.version, &first.dcid, 7, &ping);
        assert_eq!(decrypt_initial(&padding).unwrap(), ping);
        padding
    }

    /// The ClientHello of a first flight resealed as CRYPTO-only Initials of
    /// its connection, `size` bytes of the hello each and no padding.
    pub(crate) fn unpadded_initials(flight: &[Vec<u8>], size: usize) -> Vec<Vec<u8>> {
        let dcid = decrypt_initial_detailed(&flight[0]).unwrap().dcid;
        unpadded_initials_of(flight, size, &dcid)
    }

    /// [`unpadded_initials`] of another connection, Destination Connection
    /// ID `dcid`: a decoy carrying the same hello.
    pub(crate) fn unpadded_initials_of(
        flight: &[Vec<u8>],
        size: usize,
        dcid: &[u8],
    ) -> Vec<Vec<u8>> {
        let flight: Vec<_> = flight
            .iter()
            .map(|d| decrypt_initial_detailed(d).unwrap())
            .collect();
        let chunks: Vec<_> = flight
            .iter()
            .flat_map(|i| extract_crypto(&i.frames).unwrap())
            .collect();
        let hello = assemble_contiguous(&chunks).unwrap();
        assert_eq!(handshake_total_len(&hello), Some(hello.len()));
        hello
            .chunks(size)
            .enumerate()
            .map(|(n, piece)| {
                let mut frame = vec![0x06]; // CRYPTO, two-byte offset and length
                frame.extend_from_slice(&(0x4000 | (n * size) as u16).to_be_bytes());
                frame.extend_from_slice(&(0x4000 | piece.len() as u16).to_be_bytes());
                frame.extend_from_slice(piece);
                seal_initial(flight[0].version, dcid, n as u16, &frame)
            })
            .collect()
    }

    #[test]
    fn empty_crypto_frames_are_not_kept() {
        // PING, two CRYPTO frames without data, then one with.
        let frames = [1, 6, 0, 0, 6, 0x40, 0x50, 0, 6, 0, 2, 0xaa, 0xbb];
        assert_eq!(extract_crypto(&frames), Some(vec![(0, vec![0xaa, 0xbb])]));
    }

    #[test]
    fn a_crypto_less_initial_continues_the_walk() {
        let [c1, c2] = chrome155_initials();
        let padding = padding_initial(&c1);
        let walk = walk_initials(&[c1, padding, c2.clone()].concat()).unwrap();
        assert_eq!(walk.initials.len(), 3);
        assert!(extract_crypto(&walk.initials[1].frames).unwrap().is_empty());
        assert_eq!(walk.initials[2].frames, decrypt_initial(&c2).unwrap());
    }

    // Decodes a curl --http3 QUIC Initial captured off the wire, if present at
    // /tmp/quic_initial.bin: the full decrypt→CRYPTO→ClientHello→JA4q path
    // end-to-end (GCM auth succeeds only when the derivation is correct).
    #[test]
    fn decodes_real_curl_initial_if_present() {
        let Ok(bytes) = std::fs::read("/tmp/quic_initial.bin") else {
            return; // no capture available in this environment — skip
        };
        // The Initial must decrypt and yield CRYPTO chunks. The ClientHello may
        // be complete (→ JA4q) or span multiple Initials (→ None here,
        // reassembled by the sniffer): both are acceptable.
        let frames = decrypt_initial(&bytes).expect("decrypt real curl Initial");
        let chunks = extract_crypto(&frames).expect("extract CRYPTO");
        assert!(!chunks.is_empty(), "Initial carried a CRYPTO frame");
        if let Some((ja4, _, _)) = ja4q_from_initial(&bytes) {
            assert!(ja4.starts_with('q'), "JA4q must use the q prefix: {ja4}");
            eprintln!("curl QUIC JA4q = {ja4}");
        }
    }

    #[test]
    fn varint_decoding() {
        let mut p = 0;
        assert_eq!(read_varint(&[0x25], &mut p), Some(37));
        p = 0;
        assert_eq!(read_varint(&[0x7b, 0xbd], &mut p), Some(15293));
    }

    /// A captured QUIC ClientHello fixture, parsed.
    fn fixture_hello(name: &str) -> crate::tls_fp::ClientHello {
        let path = format!(
            "{}/tests/fixtures/{name}_quic_client_hello.hex",
            env!("CARGO_MANIFEST_DIR")
        );
        let hello = hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap();
        crate::tls_fp::parse_handshake_clienthello(&hello).unwrap()
    }

    /// The transport parameters of a captured QUIC ClientHello fixture.
    pub(crate) fn fixture_tps(name: &str) -> Vec<u8> {
        fixture_hello(name)
            .quic_tp
            .expect("QUIC hello carries transport parameters")
    }

    pub(crate) const CHROME_HELLOS: [&str; 6] = [
        "chrome113_full",
        "chrome120_headless_shell",
        "chrome131_headless_shell",
        "chrome142_headless_shell",
        "chrome155_headless_shell",
        "chrome155_full",
    ];

    /// A fixture's `version_information` parameter: its id and versions.
    fn version_information(name: &str) -> (u64, Vec<u32>) {
        let b = fixture_tps(name);
        let mut pos = 0;
        loop {
            let id = read_varint(&b, &mut pos).unwrap();
            let len = read_varint(&b, &mut pos).unwrap() as usize;
            let value = &b[pos..pos + len];
            pos += len;
            if matches!(id, 0x11 | 0xff73db) {
                let versions = value
                    .chunks_exact(4)
                    .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                    .collect();
                return (id, versions);
            }
        }
    }

    #[test]
    fn every_measured_chrome_greases_its_transport_parameters_and_version_list() {
        for name in CHROME_HELLOS {
            let tps = parse_transport_parameters(&fixture_tps(name)).unwrap();
            assert!(tps.grease, "{name}");
            assert!(tps.version_info, "{name}");
            assert_eq!(tps.reserved_version, Some(true), "{name}");
            assert_eq!(tps.summary(), "g1v1r1", "{name}");
            // Chrome moved from the draft codepoint to the RFC 9368 one
            // between 131 and 142; the chosen version is v1 throughout.
            let (id, versions) = version_information(name);
            let draft = ["chrome113", "chrome120", "chrome131"]
                .iter()
                .any(|v| name.starts_with(v));
            assert_eq!(id, if draft { 0xff73db } else { 0x11 }, "{name}");
            assert_eq!(versions[0], QUIC_V1, "{name}: {versions:x?}");
            // It greases the QUIC layer, not this TLS hello (why
            // `bot_score::tls_penalty` exempts h3).
            let hello = fixture_hello(name);
            assert!(!hello.has_grease && !hello.sig_alg_grease, "{name}");
        }
    }

    #[test]
    fn only_a_reserved_available_version_counts() {
        let tp = |versions: &[u32]| {
            let mut b = vec![0x11, (versions.len() * 4) as u8];
            for v in versions {
                b.extend_from_slice(&v.to_be_bytes());
            }
            parse_transport_parameters(&b).unwrap().summary()
        };
        assert_eq!(tp(&[QUIC_V1, 0x1a2a_3a4a, QUIC_V1]), "g0v1r1");
        assert_eq!(tp(&[QUIC_V1, QUIC_V2]), "g0v1r0");
        // A reserved chosen version is not a greased list.
        assert_eq!(tp(&[0x1a2a_3a4a]), "g0v1r0");
        // A list that is empty or not whole versions says nothing either way.
        assert_eq!(tp(&[]), "g0v1r?");
        let mut cut = vec![0x11, 9];
        cut.extend_from_slice(&[0, 0, 0, 1, 0x1a, 0x2a, 0x3a, 0x4a, 0]);
        assert_eq!(
            parse_transport_parameters(&cut).unwrap().summary(),
            "g0v1r?"
        );
    }

    #[test]
    fn the_rfc_version_list_is_read_before_the_draft_one() {
        let list = |id: &[u8], versions: &[u32]| {
            let mut b = id.to_vec();
            b.push((versions.len() * 4) as u8);
            for v in versions {
                b.extend_from_slice(&v.to_be_bytes());
            }
            b
        };
        // 0xff73db as a four-byte varint.
        const DRAFT: [u8; 4] = [0x80, 0xff, 0x73, 0xdb];
        let greased = list(&[0x11], &[QUIC_V1, 0x1a2a_3a4a]);
        let plain = list(&DRAFT, &[QUIC_V1, QUIC_V1]);
        for b in [
            [greased.clone(), plain.clone()].concat(),
            [plain, greased].concat(),
        ] {
            let tps = parse_transport_parameters(&b).unwrap();
            assert_eq!(tps.reserved_version, Some(true));
        }
        let draft_only = list(&DRAFT, &[QUIC_V1, 0x1a2a_3a4a]);
        assert_eq!(
            parse_transport_parameters(&draft_only).unwrap().summary(),
            "g0v1r1"
        );
    }

    #[test]
    fn other_quic_stacks_lack_part_of_it() {
        let summary = |name| {
            parse_transport_parameters(&fixture_tps(name))
                .unwrap()
                .summary()
        };
        assert_eq!(summary("curl8.14_openssl3.5"), "g0v0r0");
        assert_eq!(summary("quinn0.11"), "g1v0r0");
        assert_eq!(summary("quic-go0.54"), "g1v0r0");
        // Firefox's 0xff02de1a is a private parameter that happens to be
        // GREASE-form, and its version list does carry a reserved version.
        assert_eq!(summary("firefox158"), "g1v1r1");
    }

    #[test]
    fn quic_hellos_carry_their_stacks_extension_marks() {
        use crate::tls_fp::*;
        let hello = |name| {
            let (ja4, _, ch) =
                ja4q_from_handshake(&crate::quic_hello::tests::fixture_hello(name)).unwrap();
            assert!(ja4.starts_with('q'), "{name}: {ja4}");
            ch.marks()
        };
        for (name, marks) in [
            ("chrome155_full", MARK_ALPS_NEW | MARK_CC_BROTLI),
            ("chrome131_headless_shell", MARK_ALPS_OLD | MARK_CC_BROTLI),
            // Wire order 1, 3, 2 (TCP: 1, 2, 3).
            (
                "firefox158",
                MARK_RECORD_SIZE_LIMIT
                    | MARK_DELEGATED_CREDENTIALS
                    | MARK_CC_ZLIB
                    | MARK_CC_BROTLI
                    | MARK_CC_ZSTD,
            ),
            ("curl8.14_openssl3.5", MARK_CC_ZLIB | MARK_CC_ZSTD),
            ("quic-go0.54", 0),
            ("quinn0.11", 0),
        ] {
            assert_eq!(hello(name), marks, "{name}: {:?}", mark_names(hello(name)));
        }
        // Every captured Chrome sends ALPS over QUIC; 142 and later under
        // 0x44cd.
        for name in CHROME_HELLOS {
            let old = [
                "chrome113_full",
                "chrome120_headless_shell",
                "chrome131_headless_shell",
            ];
            let alps = if old.contains(&name) {
                MARK_ALPS_OLD
            } else {
                MARK_ALPS_NEW
            };
            assert_eq!(
                hello(name) & (MARK_ALPS_OLD | MARK_ALPS_NEW),
                alps,
                "{name}"
            );
        }
    }

    #[test]
    fn transport_parameters_that_overrun_are_not_parsed() {
        let tps = fixture_tps("chrome155_full");
        assert!(parse_transport_parameters(&tps).is_some());
        // Cut inside the value of the first parameter (0x04, four bytes).
        assert_eq!(parse_transport_parameters(&tps[..4]), None);
        // A declared length past the end.
        assert_eq!(parse_transport_parameters(&[0x04, 0x08, 0x80, 0x00]), None);
        assert_eq!(
            parse_transport_parameters(&[]),
            Some(QuicTps {
                grease: false,
                version_info: false,
                reserved_version: Some(false)
            })
        );
    }

    #[test]
    fn crypto_reassembly_accepts_retransmits_and_rejects_conflicts() {
        let hello = b"0123456789".to_vec();
        // Out of order, with an identical retransmission of the middle.
        let chunks = vec![
            (4, hello[4..8].to_vec()),
            (0, hello[..6].to_vec()),
            (4, hello[4..8].to_vec()),
            (8, hello[8..].to_vec()),
        ];
        assert_eq!(assemble_contiguous(&chunks), Some(hello.clone()));
        // A gap ends the prefix.
        assert_eq!(
            assemble_contiguous(&[(0, hello[..3].to_vec()), (5, hello[5..].to_vec())]),
            Some(hello[..3].to_vec())
        );
        // The same offset carrying different bytes: no fingerprint at all.
        assert_eq!(
            assemble_contiguous(&[(0, hello[..6].to_vec()), (4, b"XY89".to_vec())]),
            None
        );
    }
}
