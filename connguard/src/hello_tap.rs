//! The TCP ClientHello as the TLS listeners read it, for the TCP JA4.
//!
//! The bytes come from the socket, after the kernel has dropped segments with a
//! bad checksum, out of window, without ACK or failing PAWS, put the rest in
//! order and joined them. A DPI bypass's decoy hello (GoodbyeDPI, zapret) never
//! reaches it, and a hello split over TCP segments or TLS records (ByeDPI
//! `--tlsrec`, OpenSSL `-max_send_frag`) is joined back, so neither can plant a
//! JA4 or hide one. [`HelloStream`] reads the records as the rustls server does
//! (leading warning alerts, DTLS record versions, 18 KB records, 64 KiB
//! hellos), so a client that completes a handshake has shown its hello. How the
//! hello was carried is not scored: splitting it is mostly a way around
//! censorship. Record counts feed only an aggregate counter.

use std::future::{Ready, ready};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::p0f_fp::P0fFp;
use crate::tls_fp::{HelloStream, StreamHello};

/// One accepted connection's hello, until it has an outcome.
struct Pending {
    fp: Arc<P0fFp>,
    ip: IpAddr,
    port: u16,
    /// The peer is not this host: its hello feeds the capture-health counters.
    /// Local tests (loopback, or this host's public address) must not move
    /// them.
    count: bool,
    hello: HelloStream,
    /// Bytes were read.
    started: bool,
}

impl Pending {
    fn new(fp: &Arc<P0fFp>, peer: SocketAddr, local: Option<SocketAddr>, isn: Option<u32>) -> Self {
        let ip = crate::web_service::canonical_ip(peer.ip());
        // A new connection: a TCP JA4 under its key is a previous one's.
        fp.new_tcp_connection(ip, peer.port(), isn);
        let own = ip.is_loopback()
            || local.is_some_and(|l| crate::web_service::canonical_ip(l.ip()) == ip);
        Pending {
            fp: fp.clone(),
            ip,
            port: peer.port(),
            count: !own,
            hello: HelloStream::default(),
            started: false,
        }
    }

    /// Feed bytes read; true once the outcome is recorded.
    fn read(&mut self, bytes: &[u8]) -> bool {
        self.started = true;
        match self.hello.feed(bytes) {
            StreamHello::Done {
                hello,
                records,
                alerts,
            } => {
                self.fp
                    .record_tcp_hello(self.ip, self.port, *hello, records, alerts, self.count);
                true
            }
            StreamHello::NotTls | StreamHello::Malformed => {
                if self.count {
                    self.fp.note_tls_unparsed();
                }
                true
            }
            StreamHello::NeedMore => false,
        }
    }

    /// The stream ended, or was dropped, before an outcome.
    fn end(self) {
        if self.count && self.started {
            self.fp.note_tls_unparsed();
        }
    }
}

/// The innermost acceptor of a TLS listener: hands rustls a stream that
/// copies the client's first bytes to a [`HelloStream`].
#[derive(Clone)]
pub(crate) struct HelloTap {
    fp: Arc<P0fFp>,
}

impl HelloTap {
    pub(crate) fn new(fp: Arc<P0fFp>) -> Self {
        HelloTap { fp }
    }
}

impl<S> axum_server::accept::Accept<TcpStream, S> for HelloTap {
    type Stream = Tapped<TcpStream>;
    type Service = S;
    type Future = Ready<io::Result<(Self::Stream, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        // Under Nagle the `/ws` 101 waits for the ACK of the TLS session
        // tickets sent just before it: one more round trip in every `setup_us`
        // (ws_rtt), 2x the TCP RTT on a direct client.
        let _ = stream.set_nodelay(true);
        let tap = stream.peer_addr().ok().map(|peer| {
            let isn = accepted_isn(&stream);
            Pending::new(&self.fp, peer, stream.local_addr().ok(), isn)
        });
        ready(Ok((Tapped { inner: stream, tap }, service)))
    }
}

/// A TCP stream that reads its client's ClientHello on the way through. It
/// copies bytes only until the hello's outcome, never fails or delays a read,
/// and passes writes through.
pub(crate) struct Tapped<T> {
    inner: T,
    tap: Option<Pending>,
}

impl<T> Drop for Tapped<T> {
    fn drop(&mut self) {
        if let Some(tap) = self.tap.take() {
            tap.end();
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Tapped<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (before, room) = (buf.filled().len(), buf.remaining() > 0);
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled
            && let Some(tap) = self.tap.as_mut()
        {
            let read = &buf.filled()[before..];
            if !read.is_empty() {
                if tap.read(read) {
                    self.tap = None;
                }
            } else if room && let Some(tap) = self.tap.take() {
                // End of stream.
                tap.end();
            }
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Tapped<T> {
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

/// The client at `peer` opens a TCP connection to the TLS listener and sends
/// `bytes` first: what [`Tapped`] records for it, without the socket.
#[cfg(test)]
pub(crate) fn replay(fp: &Arc<P0fFp>, peer: SocketAddr, bytes: &[u8]) {
    let mut tap = Pending::new(fp, peer, None, None);
    if !tap.read(bytes) {
        tap.end();
    }
}

/// A listener whose connections keep the SYN that opened them
/// ([`accepted_isn`]), with a queue for more than std's 128 of them. A visitor
/// who vanished, with a WebSocket open for example, is noticed after 3 minutes.
pub(crate) fn listen(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(addr)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // Accepted connections inherit them.
        let options: [(_, _, libc::c_int); 5] = [
            (libc::IPPROTO_TCP, libc::TCP_SAVE_SYN, 1),
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
            (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 120),
            (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15),
            (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4),
        ];
        for (level, name, value) in &options {
            // SAFETY: the descriptor lives as long as `listener`, and setsockopt
            // reads one c_int. Without any of them the server works as before.
            unsafe {
                libc::setsockopt(
                    listener.as_raw_fd(),
                    *level,
                    *name,
                    (value as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        // SAFETY: as above.
        unsafe { libc::listen(listener.as_raw_fd(), 4096) };
    }
    Ok(listener)
}

/// The sequence number of the SYN that opened this connection, from the copy
/// the kernel kept; `None` when it answered with a SYN cookie. The kernel
/// gives the copy once.
#[cfg(target_os = "linux")]
fn accepted_isn(stream: &TcpStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut syn = [0u8; 512];
    let mut len = syn.len() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `syn`.
    let read = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_SAVED_SYN,
            syn.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if read != 0 {
        return None;
    }
    let syn = etherparse::LaxSlicedPacket::from_ip(syn.get(..len as usize)?).ok()?;
    match syn.transport? {
        etherparse::TransportSlice::Tcp(tcp) => Some(tcp.sequence_number()),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn accepted_isn(_: &TcpStream) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum_server::accept::Accept;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn chrome155_hello() -> Vec<u8> {
        let hex = include_str!("../tests/fixtures/chrome155_client_hello.hex");
        hex::decode(hex.split_whitespace().collect::<String>()).unwrap()
    }

    /// The hello in `record` re-framed: records of `sizes` bytes, then one
    /// with the rest (OpenSSL's `-max_send_frag 512`, ByeDPI's `--tlsrec`).
    fn reframe(record: &[u8], sizes: &[usize]) -> Vec<Vec<u8>> {
        let mut hs = &record[5..];
        let mut out = Vec::new();
        for &n in sizes.iter().chain(std::iter::once(&usize::MAX)) {
            let (body, rest) = hs.split_at(n.min(hs.len()));
            let mut rec = vec![0x16, 0x03, 0x01];
            rec.extend((body.len() as u16).to_be_bytes());
            rec.extend(body);
            out.push(rec);
            hs = rest;
        }
        out
    }

    /// A client that is not this host.
    fn public(port: u16) -> SocketAddr {
        SocketAddr::from(([203, 0, 113, 29], port))
    }

    fn unparsed(fp: &P0fFp) -> u64 {
        fp.capture_health().tls_hellos_unparsed
    }

    #[test]
    fn one_record_hello_is_recorded_as_the_fixture_parses() {
        let record = chrome155_hello();
        let fp = Arc::new(P0fFp::detached(90));
        replay(&fp, public(40_001), &record);
        let rec = fp.lookup_ja4_exact(public(0).ip(), 40_001).expect("JA4");
        let ch = crate::tls_fp::parse_client_hello(&record).unwrap();
        let (ja4, ja4_r) = crate::tls_fp::ja4(&ch);
        assert_eq!((rec.ja4, rec.ja4_r), (ja4, ja4_r));
        assert_eq!((rec.legacy, rec.non_chromium_suites), (0, false));
        assert_eq!(rec.has_grease, ch.has_grease);
        assert_eq!(rec.alpn, ch.alpns);
        assert_eq!(usize::from(rec.client_hello_bytes), ch.hello_len);
        let h = fp.capture_health();
        assert_eq!((h.tls_hellos, h.tls_hellos_multi_record), (1, 0));
    }

    #[test]
    fn a_hello_split_over_records_or_after_an_alert_gives_the_same_ja4() {
        let record = chrome155_hello();
        let split = reframe(&record, &[512, 512, 512]).concat();
        assert_eq!(split.len(), record.len() + 15);
        // A warning alert first (user_canceled), which rustls lets pass.
        let warned = [&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a][..], &record].concat();

        let fp = Arc::new(P0fFp::detached(90));
        replay(&fp, public(40_002), &record);
        assert_eq!(fp.capture_health().tls_hellos_multi_record, 0);
        replay(&fp, public(40_003), &split);
        replay(&fp, public(40_004), &warned);
        let ja4 = |port| fp.lookup_ja4_exact(public(0).ip(), port).unwrap().ja4;
        assert_eq!(ja4(40_003), ja4(40_002));
        assert_eq!(ja4(40_004), ja4(40_002));
        let h = fp.capture_health();
        assert_eq!(
            (
                h.tls_hellos,
                h.tls_hellos_multi_record,
                h.tls_hellos_after_alert
            ),
            (3, 1, 1)
        );
    }

    #[test]
    fn a_hello_read_a_byte_at_a_time_or_with_records_after_it() {
        let record = chrome155_hello();
        let fp = Arc::new(P0fFp::detached(90));
        let mut tap = Pending::new(&fp, public(40_010), None, None);
        let (last, head) = record.split_last().unwrap();
        assert!(head.iter().all(|b| !tap.read(&[*b])));
        assert!(tap.read(&[*last]));
        assert!(fp.lookup_ja4_exact(public(0).ip(), 40_010).is_some());
        // TLS 1.3 middlebox compatibility: a ChangeCipherSpec record may
        // follow the hello in the same read.
        let mut with_ccs = record.clone();
        with_ccs.extend([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        replay(&fp, public(40_011), &with_ccs);
        assert!(fp.lookup_ja4_exact(public(0).ip(), 40_011).is_some());
        let h = fp.capture_health();
        assert_eq!((h.tls_hellos, h.tls_hellos_unparsed), (2, 0));
    }

    #[test]
    fn what_is_not_a_hello_is_counted_unparsed() {
        let record = chrome155_hello();
        let mut alert_inside = reframe(&record, &[512]).swap_remove(0);
        alert_inside.extend([0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a]);
        let server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        // Declares a hello of 64 KiB.
        let too_long = vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00];
        // A 16,000-byte hello in 1-byte records, cut off after 64 KiB.
        let mut dribble = vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x3e, 0x80];
        while dribble.len() <= 64 * 1024 {
            dribble.extend([0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
        }
        let five_alerts = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5a].repeat(5);
        let fp = Arc::new(P0fFp::detached(90));
        let cases: [&[u8]; 6] = [
            b"GET / HTTP/1.1\r\n",
            &alert_inside,
            &server_hello,
            &too_long,
            &dribble,
            &five_alerts,
        ];
        for (n, bytes) in cases.into_iter().enumerate() {
            replay(&fp, public(40_100 + n as u16), bytes);
            assert_eq!(unparsed(&fp), n as u64 + 1, "case {n}");
        }
        let h = fp.capture_health();
        assert_eq!((h.tls_hellos, h.tls_hellos_multi_record), (0, 0));
        assert!(fp.lookup_ja4(public(0).ip(), 0, false).is_none());
    }

    #[test]
    fn our_own_traffic_is_recorded_but_not_counted() {
        let fp = Arc::new(P0fFp::detached(90));
        let ours: SocketAddr = "203.0.113.13:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.13]:40200".parse().unwrap();
        let record = chrome155_hello();
        for (peer, local) in [
            (SocketAddr::from(([127, 0, 0, 1], 40_201)), None),
            ("[::1]:40202".parse().unwrap(), None),
            (mapped, Some(ours)),
        ] {
            let mut tap = Pending::new(&fp, peer, local, None);
            assert!(!tap.count, "{peer}");
            assert!(tap.read(&record));
            let ip = crate::web_service::canonical_ip(peer.ip());
            assert!(fp.lookup_ja4_exact(ip, peer.port()).is_some());
            Pending::new(&fp, peer, local, None).read(b"GET / HTTP/1.1\r\n");
        }
        assert!(Pending::new(&fp, public(40_203), Some(ours), None).count);
        let h = fp.capture_health();
        assert_eq!((h.tls_hellos, h.tls_hellos_unparsed), (0, 0));
    }

    #[tokio::test]
    async fn a_stream_that_stops_inside_a_hello_is_counted_once() {
        let fp = Arc::new(P0fFp::detached(90));
        let start = &chrome155_hello()[..100];
        let tapped = |fp: &Arc<P0fFp>| {
            let (client, server) = tokio::io::duplex(4096);
            let tap = Some(Pending::new(fp, public(40_300), None, None));
            (client, Tapped { inner: server, tap })
        };
        // The end of the stream.
        let (mut client, mut server) = tapped(&fp);
        client.write_all(start).await.unwrap();
        drop(client);
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, start);
        assert_eq!(unparsed(&fp), 1);
        drop(server);
        assert_eq!(unparsed(&fp), 1);
        // The server dropping the stream.
        let (mut client, mut server) = tapped(&fp);
        client.write_all(start).await.unwrap();
        let mut buf = [0; 50];
        server.read_exact(&mut buf).await.unwrap();
        drop(server);
        assert_eq!(unparsed(&fp), 2);
        // A connection that sent nothing.
        drop(tapped(&fp));
        assert_eq!(unparsed(&fp), 2);
        assert_eq!(fp.capture_health().tls_hellos, 0);
    }

    #[tokio::test]
    async fn the_kernel_names_the_syn_of_an_accepted_connection() {
        for (bind, family) in [("127.0.0.1:0", 4), ("[::1]:0", 6)] {
            let listener = listen(bind.parse().unwrap()).unwrap();
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let addr = listener.local_addr().unwrap();
            let (_client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let (stream, _) = server.unwrap();
            assert!(accepted_isn(&stream).is_some(), "IPv{family}");
            assert_eq!(accepted_isn(&stream), None);
        }
        // A listener that did not ask for it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        assert_eq!(accepted_isn(&server.unwrap().0), None);
    }

    #[tokio::test]
    async fn the_listener_stream_passes_bytes_through_and_records_its_hello() {
        let fp = Arc::new(P0fFp::detached(90));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tap = HelloTap::new(fp.clone());
        let record = chrome155_hello();
        let send = |records: Vec<Vec<u8>>| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            for rec in &records {
                s.write_all(rec).await.unwrap();
                s.flush().await.unwrap();
            }
            s.shutdown().await.unwrap();
            s.local_addr().unwrap().port()
        };

        let records = reframe(&record, &[512, 512, 512]);
        let client = tokio::spawn(send(records.clone()));
        let (stream, _) = listener.accept().await.unwrap();
        assert!(!stream.nodelay().unwrap());
        let (mut tapped, ()) = tap.accept(stream, ()).await.unwrap();
        // Writes are not held for an ACK (Nagle off), the `/ws` 101 included.
        assert!(tapped.inner.nodelay().unwrap());
        let mut got = Vec::new();
        tapped.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, records.concat());
        let port = client.await.unwrap();
        let rec = fp
            .lookup_ja4_exact(IpAddr::from([127, 0, 0, 1]), port)
            .expect("JA4 of a loopback client");
        let ch = crate::tls_fp::parse_client_hello(&record).unwrap();
        assert_eq!(rec.ja4, crate::tls_fp::ja4(&ch).0);

        // Half a record, then the client closes.
        let client = tokio::spawn(send(vec![record[..700].to_vec()]));
        let (stream, _) = listener.accept().await.unwrap();
        let (mut tapped, ()) = tap.accept(stream, ()).await.unwrap();
        let mut got = Vec::new();
        tapped.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 700);
        drop(tapped);
        client.await.unwrap();

        // This host's own traffic: no counter moved.
        let h = fp.capture_health();
        assert_eq!(
            (
                h.tls_hellos,
                h.tls_hellos_without_syn,
                h.tls_hellos_multi_record,
                h.tls_hellos_unparsed
            ),
            (0, 0, 0, 0)
        );
    }
}
