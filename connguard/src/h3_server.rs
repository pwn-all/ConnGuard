//! In-process HTTP/3 (QUIC) listener on UDP 443.
//!
//! Runs alongside the TCP axum server (HTTP/1.1 + HTTP/2), sharing the same
//! rustls certificate. It serves what the pages need over h3: `GET /`,
//! `GET|POST /me` (the verdict), the check page and the static subresources
//! (probe JS, honeypot images), so that once a browser caches the advertised
//! `Alt-Svc: h3=":443"` the page and its `/me` request travel over HTTP/3. In
//! front of a site ([`crate::waf`]) it forwards the site's requests too.
//!
//! The scoring/signal logic is shared with the TCP side via [`crate::bot_score`];
//! only the transport differs. Requests handled here are tagged
//! `http::Version::HTTP_3`, which is what flips `protocol` to `"h3"`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::{Response, StatusCode, Version, header};
use http_body_util::BodyExt;
use rustls::pki_types::pem::PemObject;
use tokio::{sync::Semaphore, time::timeout};

use crate::bot_score;
use crate::web_service::AppState;

// Admission is non-blocking so overload cannot grow a queue of waiting tasks.
static H3_CONNECTIONS: Semaphore = Semaphore::const_new(MAX_CONNECTIONS);
const MAX_CONNECTIONS: usize = 1024;

pub(crate) fn connections() -> usize {
    MAX_CONNECTIONS - H3_CONNECTIONS.available_permits()
}
static H3_REQUESTS: Semaphore = Semaphore::const_new(1024);
const H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const H3_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const H3_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

struct H3ReadyGuard;

impl Drop for H3ReadyGuard {
    fn drop(&mut self) {
        bot_score::set_h3_enabled(false);
    }
}

/// Build the QUIC endpoint from the same PEM cert/key the TCP server uses and
/// serve h3 forever. Returns only on a fatal bind/cert error.
pub async fn serve(
    state: AppState,
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    closing: &'static Semaphore,
) -> anyhow::Result<()> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let endpoint = quinn::Endpoint::server(quic_config(tls)?, addr)?;
    bot_score::set_h3_enabled(true);
    let _ready_guard = H3ReadyGuard;
    println!("🚀 HTTP/3 (QUIC) listening on udp://{addr}");

    while let Some(incoming) = endpoint.accept().await {
        if closing.is_closed() {
            incoming.refuse();
            continue;
        }
        // One packet with a forged source holds a place until the handshake times
        // out, so that half of them, and most of an address's, are for clients
        // that receive at theirs.
        let held = crate::drops::CONNECTIONS.held(incoming.remote_address().ip());
        if (held >= 64 || connections() > 512) && incoming.may_retry() {
            let _ = incoming.retry();
            continue;
        }
        let (Some(open), Ok(permit)) = (
            crate::drops::CONNECTIONS.enter(incoming.remote_address().ip()),
            H3_CONNECTIONS.try_acquire(),
        ) else {
            incoming.refuse();
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _permits = (open, permit);
            // Per-connection errors (timeouts, resets) are expected and ignored.
            let _ = handle_connection(incoming, state, closing).await;
        });
    }
    Ok(())
}

/// The listener's QUIC config around `tls`.
fn quic_config(mut tls: rustls::ServerConfig) -> anyhow::Result<quinn::ServerConfig> {
    // HTTP/3 ALPN. (h3 has been on the final RFC 9114 token since draft-29.)
    tls.alpn_protocols = vec![b"h3".to_vec()];

    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    // Tapped: each connection's ClientHello is parsed from its own CRYPTO data.
    let tapped = crate::quic_hello::TapServerConfig::new(Arc::new(qsc));
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(tapped));
    // quinn's own default, named so `QuicRtt` can tell "no sample yet".
    let mut transport = quinn::TransportConfig::default();
    transport.initial_rtt(QUIC_INITIAL_RTT);
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    // What a client may make us keep: by default 1.25 MB for each stream.
    transport.receive_window((2u32 << 20).into());
    transport.send_window(4 << 20);
    transport.datagram_receive_buffer_size(None);
    transport.max_idle_timeout(Some(Duration::from_secs(45).try_into()?));
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

/// `closing`: once it is closed, the connection takes no new requests. The client
/// ends it, or the process does.
async fn handle_connection(
    incoming: quinn::Incoming,
    state: AppState,
    closing: &Semaphore,
) -> anyhow::Result<()> {
    let orig_dst_cid = OrigDstCid(incoming.orig_dst_cid());
    // Every request on the connection is judged by the address its handshake
    // went to, also after the client moves: quinn reports a new address from
    // the first packet sent from it, before the path challenge is answered, so
    // a client that can forge a source could pick its verdict's IP. Taken here:
    // that packet can be in before the finished handshake is.
    let remote = incoming.remote_address();
    let conn = timeout(H3_HANDSHAKE_TIMEOUT, incoming).await??;
    // The minimum the handshake's own samples left (`QuicRtt::from_stats`).
    let handshake_min = conn.stats().path.min_rtt;
    // A block: the handshake data is a `Box<dyn Any>`, which must not be held
    // across an await.
    let (server_name, quic_hello) = {
        let tap = conn
            .handshake_data()
            .and_then(|data| data.downcast::<crate::quic_hello::TapHandshake>().ok());
        let server_name = tap
            .as_ref()
            .and_then(|tap| {
                tap.inner
                    .downcast_ref::<quinn::crypto::rustls::HandshakeData>()
            })
            .and_then(|data| data.server_name.as_deref())
            .map(Arc::from);
        (
            crate::stack_fp::TlsServerName(server_name),
            tap.and_then(|tap| tap.hello.clone()),
        )
    };
    // The client's control-stream SETTINGS and first request headers, copied
    // as h3 reads them. h3 0.0.9 advertises no QPACK_MAX_TABLE_CAPACITY, so a
    // client cannot use the dynamic table and its field sections have Required
    // Insert Count 0, which the pseudo-header walk needs: an upgrade that
    // advertises a table silences the check (test_quic.py asserts Chrome's
    // `server.h3.pseudo`).
    let preface = crate::h3_tap::H3Tap::default();
    // What the connection asked for so far, as TCP's `WithPrefix` keeps it.
    let requests = crate::stack_fp::ConnRequests::default();
    let quic = conn.clone();
    let mut h3 = h3::server::builder()
        // By default there is no limit, unlike for HTTP/1.1 and HTTP/2.
        .max_field_section_size(64 * 1024)
        .build(crate::h3_tap::TapConn::new(
            h3_quinn::Connection::new(conn),
            preface.clone(),
        ))
        .await?;

    // Handle each request stream concurrently. Browsers multiplex the page,
    // its subresources and the /me XHR over one h3 connection at once; handling
    // them sequentially would stall the later streams. Inlining the work in the
    // spawned task lets the stream types stay inferred (no generic-bound plumbing).
    let mut leaving = false;
    loop {
        let accepted = tokio::select! {
            biased;
            _ = closing.acquire(), if !leaving => {
                leaving = true;
                // GOAWAY says from which stream on none is handled. With 0, h3 names
                // the last one it accepted: a client would send that order again
                // while the site works on it. So one far ahead, and what still comes
                // is refused one by one.
                h3.shutdown(1 << 20).await?;
                continue;
            }
            accepted = h3.accept() => accepted,
        };
        match accepted {
            Ok(Some(mut resolver)) => {
                // No limit for all together: a few hosts would keep it used up.
                let unread = crate::drops::UNREAD.enter(remote.ip());
                let Some(unread) = unread.filter(|_| !leaving) else {
                    // A bare drop ends the stream without headers, which costs
                    // the client its whole connection.
                    h3::quic::SendStream::<Bytes>::reset(
                        &mut resolver.frame_stream,
                        h3::error::Code::H3_REQUEST_REJECTED.value(),
                    );
                    continue;
                };
                let state = state.clone();
                let server_name = server_name.clone();
                let quic_hello = quic_hello.clone();
                let preface = preface.clone();
                let requests = requests.clone();
                let quic = quic.clone();
                let request = async move {
                    let Ok(Ok((mut req, mut stream))) =
                        timeout(H3_HEADER_TIMEOUT, resolver.resolve_request()).await
                    else {
                        return;
                    };
                    req.extensions_mut().insert(server_name);
                    req.extensions_mut().insert(orig_dst_cid);
                    req.extensions_mut().insert(preface);
                    let earlier = requests.note(&req);
                    req.extensions_mut().insert(earlier);
                    req.extensions_mut().insert(requests);
                    if let Some(hello) = quic_hello {
                        req.extensions_mut().insert(hello);
                    }

                    // In front of a site: its answer is streamed on a task of
                    // its own, which has neither the limits nor the deadline of
                    // ConnGuard's own endpoints.
                    let mut answer = None;
                    let admission = crate::waf::admit(
                        &state,
                        req.method(),
                        req.uri(),
                        req.headers(),
                        remote.ip(),
                        true,
                    );
                    match admission.await {
                        Some(crate::waf::Admission::Forward(visitor)) => {
                            tokio::spawn(async move {
                                let (mut send, recv) = stream.split();
                                let mut upload = SiteUpload {
                                    stream: recv,
                                    first: None,
                                };
                                let head = req.method() == http::Method::HEAD;
                                let answer = async {
                                    // Over TCP hyper sends this.
                                    let expect = req.headers().get_all(header::EXPECT);
                                    if expect.iter().next().is_some()
                                        && expect.iter().all(|value| {
                                            value.as_bytes().eq_ignore_ascii_case(b"100-continue")
                                        })
                                    {
                                        req.headers_mut().remove(header::EXPECT);
                                        let go_on = Response::builder().status(100).body(());
                                        let _ = send.send_response(go_on.unwrap()).await;
                                    }
                                    // Any method may bring a body without its
                                    // length: only the stream can tell.
                                    let sized = req.headers().contains_key(header::CONTENT_LENGTH);
                                    if !sized {
                                        let first =
                                            timeout(crate::waf::UPLOAD_IDLE, upload.frame()).await;
                                        upload.first = match first.map(Option::transpose) {
                                            Ok(Ok(frame)) => frame,
                                            _ => {
                                                send.stop_stream(
                                                    h3::error::Code::H3_REQUEST_INCOMPLETE,
                                                );
                                                return;
                                            }
                                        };
                                    }
                                    // `forward` counts it from here.
                                    drop(unread);
                                    let body = match sized || upload.first.is_some() {
                                        true => axum::body::Body::new(upload),
                                        false => axum::body::Body::empty(),
                                    };
                                    let req = req.map(|()| body);
                                    let response =
                                        crate::waf::forward(&state, req, remote.ip(), visitor)
                                            .await;
                                    send_site_response(send, response, head).await;
                                };
                                // Nothing else ends a request whose visitor
                                // left while the site was silent.
                                tokio::select! {
                                    () = answer => {}
                                    _ = quic.closed() => {}
                                }
                            });
                            return;
                        }
                        Some(crate::waf::Admission::Own { uri, public }) => {
                            *req.uri_mut() = uri;
                            if public {
                                req.extensions_mut().insert(crate::waf::Public);
                            }
                        }
                        Some(crate::waf::Admission::Answer(reply)) => answer = Some(reply),
                        None => {}
                    }

                    drop(unread);

                    let busy = || {
                        let status = StatusCode::TOO_MANY_REQUESTS;
                        Some(crate::guard::error(status, "busy"))
                    };
                    let mut _open = None;
                    if answer.is_none() {
                        _open = crate::drops::REQUESTS.enter(remote.ip());
                        if _open.is_none() {
                            answer = busy();
                        }
                    }

                    // Over TCP a refused request never reaches the log either.
                    let log_id = match answer {
                        Some(_) => 0,
                        None => crate::request_log::start(&req, Some(remote)),
                    };
                    let log_started = std::time::Instant::now();
                    // Drain the request body (only POST /me carries one). Cap at
                    // 64 KiB and *reject* (413) rather than truncate — a truncated
                    // JSON body would silently deserialize to Default and look
                    // cleaner than the real (oversized) request intended.
                    const MAX_BODY: usize = 64 * 1024;
                    let mut body = Vec::new();
                    let mut too_large = false;
                    let mut body_complete = true;
                    'body: while answer.is_none() {
                        let mut chunk = match stream.recv_data().await {
                            Ok(Some(chunk)) => chunk,
                            Ok(None) => break,
                            Err(_) => {
                                body_complete = false;
                                break;
                            }
                        };
                        while chunk.has_remaining() {
                            let c = chunk.chunk();
                            if c.len() > MAX_BODY - body.len() {
                                too_large = true;
                                break 'body;
                            }
                            crate::request_log::body_chunk(log_id, body.len(), c);
                            body.extend_from_slice(c);
                            let n = c.len();
                            chunk.advance(n);
                        }
                    }

                    crate::request_log::body_end(log_id, body.len(), body_complete && !too_large);
                    // A cut-off request must not spend a one-time code or log a verdict.
                    // Reset: a bare drop ends the stream without headers, which costs
                    // the client its whole connection.
                    if !body_complete {
                        stream.stop_stream(h3::error::Code::H3_REQUEST_INCOMPLETE);
                        return;
                    }
                    // Read once the body is in, so a POST sees the page load's
                    // samples.
                    if req.method() == http::Method::POST
                        && let Some(rtt) = QuicRtt::read(&quic, remote, handshake_min)
                    {
                        req.extensions_mut().insert(rtt);
                    }
                    // Only now: unfinished bodies would hold what all share.
                    let _permit = H3_REQUESTS.try_acquire();
                    if answer.is_none() && _permit.is_err() {
                        answer = busy();
                    }
                    let reply = if let Some(reply) = answer {
                        reply
                    } else if too_large {
                        payload_too_large()
                    } else {
                        let mut reply = route(&state, &req, remote, &body).await;
                        if reply.status == StatusCode::OK
                            && let Some(sealed) =
                                crate::guard::sealed(&state, req.uri().path(), req.extensions())
                        {
                            reply.body = sealed.into();
                        }
                        reply
                    };
                    crate::request_log::finish(log_id, reply.status, log_started);
                    let completed_asset = delivered_asset(&req, &reply);

                    let mut builder = Response::builder()
                        .status(reply.status)
                        .header(header::CONTENT_TYPE, reply.content_type)
                        .header(header::CONTENT_LENGTH, reply.body.len())
                        .header("alt-svc", bot_score::ALT_SVC_H3)
                        .header(header::CACHE_CONTROL, reply.cache_control)
                        .header(header::VARY, "User-Agent")
                        // Response hardening at parity with the TCP `security`
                        // layer (h3 bypasses the axum middleware stack).
                        .header("x-content-type-options", "nosniff")
                        .header("cross-origin-resource-policy", "same-site")
                        .header(
                            "referrer-policy",
                            if req.uri().path().starts_with("/guard/") {
                                "no-referrer"
                            } else {
                                "strict-origin-when-cross-origin"
                            },
                        )
                        .header("x-frame-options", "DENY")
                        .header(
                            "permissions-policy",
                            "geolocation=(), camera=(), microphone=()",
                        );
                    // In front of a site that is the site's to say.
                    if state.guard.waf.is_none() {
                        builder = builder.header(
                            "strict-transport-security",
                            "max-age=63072000; includeSubDomains; preload",
                        );
                    }
                    let default = || crate::web_service::content_security_policy(req.uri().path());
                    let own = state.guard.waf.is_none();
                    if let Some(csp) = reply.csp.or_else(|| own.then(default)) {
                        builder = builder.header("content-security-policy", csp);
                    }
                    if let Some(cookie) = reply.set_cookie {
                        builder = builder.header(header::SET_COOKIE, cookie);
                    }
                    if crate::guard::later(reply.status) {
                        builder = builder.header(header::RETRY_AFTER, "60");
                    }
                    if let Some(location) = reply.location {
                        builder = builder.header(header::LOCATION, location);
                    }
                    let response = builder.body(()).unwrap_or_else(|_| Response::new(()));

                    if stream.send_response(response).await.is_ok() {
                        let data_ok = req.method() == http::Method::HEAD
                            || stream.send_data(Bytes::from(reply.body)).await.is_ok();
                        let finish_ok = stream.finish().await.is_ok();
                        if data_ok
                            && finish_ok
                            && let Some((token, n, fetch)) = completed_asset
                        {
                            record_delivered_asset(&state, &token, n, fetch, remote);
                        }
                    }
                };
                tokio::spawn(async move {
                    let _ = timeout(H3_REQUEST_TIMEOUT, request).await;
                });
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Ok(())
}

/// A request body on its way to the site.
struct SiteUpload<S> {
    stream: h3::server::RequestStream<S, Bytes>,
    /// Read before the rest was asked for.
    first: Option<http_body::Frame<Bytes>>,
}

impl<S: h3::quic::RecvStream> http_body::Body for SiteUpload<S>
where
    Self: Unpin,
{
    type Data = Bytes;
    type Error = h3::error::StreamError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if let Some(first) = self.first.take() {
            return std::task::Poll::Ready(Some(Ok(first)));
        }
        // h3 reports an empty DATA frame as it does the end; only the end stays.
        // Data after more empty frames than this ends the connection below:
        // better than a body cut short that looks whole.
        for _ in 0..=64 {
            if let Some(mut chunk) = std::task::ready!(self.stream.poll_recv_data(cx))? {
                let data = chunk.copy_to_bytes(chunk.remaining());
                return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(data))));
            }
        }
        let end = std::task::ready!(self.stream.poll_recv_trailers(cx));
        std::task::Poll::Ready(end.err().map(Err))
    }
}

async fn send_site_response<S: h3::quic::SendStream<Bytes>>(
    mut stream: h3::server::RequestStream<S, Bytes>,
    response: axum::response::Response,
    head: bool,
) {
    let (parts, mut body) = response.into_parts();
    let mut response = Response::builder().status(parts.status).body(()).unwrap();
    *response.headers_mut() = parts.headers;
    if stream.send_response(response).await.is_err() {
        return;
    }
    while !head && let Some(frame) = body.frame().await {
        let Ok(frame) = frame else {
            // The site broke off: a clean end would pass for the whole answer.
            stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return;
        };
        if let Ok(data) = frame.into_data()
            && stream.send_data(data).await.is_err()
        {
            return;
        }
    }
    let _ = stream.finish().await;
}

/// The Destination Connection ID of the client's first Initial
/// (`Incoming::orig_dst_cid()`): the sniffer keeps each QUIC hello under its
/// first flight's DCID (`P0fFp::lookup_ja4q_exact`), so a request reads its
/// own connection's record, not the last one completed on its 4-tuple. After a
/// Retry it is still the first flight's, which carried the same hello.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OrigDstCid(pub(crate) quinn::ConnectionId);

/// quinn's initial RTT, set explicitly: until a first sample `min_rtt` reads
/// exactly this, which is no measurement.
const QUIC_INITIAL_RTT: Duration = Duration::from_millis(333);

/// ACK frames the client must have sent before its RTT is read (frames, not
/// samples: quinn samples only when the largest acknowledged packet
/// advances). By 16 frames the minimum is within 0.7 ms of the `/ws`
/// handshakes; at 8-12 it is up to 11 ms over them. Chrome's page reaches
/// `POST /me` after 69-86 frames cold and 21-27 warm, Firefox's after 30-37
/// cold and 9-14 warm (left unread).
const QUIC_RTT_MIN_ACKS: u64 = 16;

/// This connection's RTT as quinn measured it from the client's ACKs: the
/// lowest sample (ack delay not subtracted) and the smoothed value (never
/// below the minimum). Read for one request and kept nowhere.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct QuicRtt {
    pub(crate) min_us: u64,
    pub(crate) smoothed_us: u64,
}

impl QuicRtt {
    fn read(conn: &quinn::Connection, remote: SocketAddr, handshake_min: Duration) -> Option<Self> {
        // After a migration quinn keeps the old estimator (an IPv4 rebinding
        // to the same IP) or starts a new one, while the verdict scores the
        // address the connection started from.
        if conn.remote_address() != remote {
            return None;
        }
        Self::from_stats(&conn.stats(), handshake_min)
    }

    /// Only a minimum set after the handshake: the handshake's samples carry
    /// the client's certificate checks, and an Initial ACK forged from the
    /// cleartext connection ID would stay the minimum for good.
    fn from_stats(stats: &quinn::ConnectionStats, handshake_min: Duration) -> Option<Self> {
        let min = stats.path.min_rtt;
        let post_handshake =
            min != QUIC_INITIAL_RTT && (handshake_min == QUIC_INITIAL_RTT || min < handshake_min);
        (stats.frame_rx.acks >= QUIC_RTT_MIN_ACKS && post_handshake).then(|| QuicRtt {
            min_us: u64::try_from(min.as_micros()).unwrap_or(u64::MAX),
            smoothed_us: u64::try_from(stats.path.rtt.max(min).as_micros()).unwrap_or(u64::MAX),
        })
    }

    /// `(min, smoothed)` in ms, the order `geo_rtt::quic_rtt_penalty` takes.
    pub(crate) fn ms(self) -> (f64, f64) {
        (
            self.min_us as f64 / 1000.0,
            self.smoothed_us as f64 / 1000.0,
        )
    }
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) content_type: String,
    pub(crate) cache_control: &'static str,
    pub(crate) csp: Option<&'static str>,
    pub(crate) set_cookie: Option<String>,
    pub(crate) location: Option<String>,
    pub(crate) body: Vec<u8>,
}

/// The honeypot tile this reply serves, if any, and how it was requested
/// ([`crate::honeypot::DecoyFetch`]). It is recorded only after its body was
/// fully sent ([`record_delivered_asset`]) — the TCP handler's gate.
pub(crate) fn delivered_asset(
    req: &http::Request<()>,
    reply: &Reply,
) -> Option<(String, u8, crate::honeypot::DecoyFetch)> {
    if reply.status == StatusCode::OK
        && req.method() == http::Method::GET
        && crate::web_service::message_for_gptbot(req.headers()).is_none()
    {
        let (token, n) = parse_honeypot_path(req.uri().path())?;
        Some((token, n, crate::honeypot::DecoyFetch::of(req.headers())))
    } else {
        None
    }
}

pub(crate) fn record_delivered_asset(
    state: &AppState,
    token: &str,
    n: u8,
    fetch: crate::honeypot::DecoyFetch,
    remote: SocketAddr,
) {
    if state
        .honeypot
        .record_fetch(token, n, remote.ip(), true, fetch)
    {
        state
            .behavior
            .record_session(token, crate::behavior::now_us());
    }
}

/// Route an h3 request to the same logic as the TCP side. Tags the connection
/// as HTTP/3 so the verdict's `protocol` reads `"h3"`.
pub(crate) async fn route(
    state: &AppState,
    req: &http::Request<()>,
    remote: SocketAddr,
    body: &[u8],
) -> Reply {
    if let Some(message) = crate::web_service::message_for_gptbot(req.headers()) {
        return plain(StatusCode::OK, message);
    }
    let path = req.uri().path();
    if matches!(path, "/guard/check" | "/guard/complete" | "/guard/redeem") {
        let (parts, ()) = req.clone().into_parts();
        let body = Bytes::copy_from_slice(body);
        return crate::guard::route_off_thread(state.clone(), parts, remote.ip(), true, body).await;
    }
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let is_get = req.method() == http::Method::GET;
    let is_post = req.method() == http::Method::POST;
    if !is_get && !is_post {
        return method_not_allowed();
    }

    // This request arrived over QUIC/HTTP-3 → record the h3 fingerprint for this IP.
    state.mark_h3(remote.ip());
    let quic_dcid = req.extensions().get::<OrigDstCid>().map(|cid| &cid.0[..]);

    // Decoy tile fetched over h3: note the request, server-side, then serve the
    // tile. Delivery is recorded once the body is sent (`record_delivered_asset`).
    if is_get && let Some((token, n)) = parse_honeypot_path(path) {
        return match state.honeypot.tile(&token, n) {
            Some(bytes) => {
                let fetch = crate::honeypot::DecoyFetch::of(req.headers());
                state.honeypot.record_request(&token, n, remote.ip(), fetch);
                Reply {
                    status: StatusCode::OK,
                    content_type: "image/bmp".to_owned(),
                    cache_control: "no-store, max-age=0",
                    csp: None,
                    set_cookie: None,
                    location: None,
                    body: bytes,
                }
            }
            None => not_found(),
        };
    }

    // Server signals for this connection, marked HTTP/3 (h3_seen = true).
    let mut server = bot_score::collect_server_signals(
        &state.fp,
        &state.geo,
        &state.asn,
        remote,
        Version::HTTP_3,
        quic_dcid,
        ua,
        true,
        state.honeypot.summary_for_ip(remote.ip()),
        crate::web_service::http_fingerprint(req.headers()),
    );
    crate::web_service::apply_quic_hello(&mut server, req.extensions());

    match (is_post, path) {
        // --- public discovery/status parity with the TCP router ---
        (false, "/api/status") => json_obj_reply(&crate::web_service::api_status_value()),
        (false, "/api/agent/services") => {
            json_obj_reply(&crate::web_service::agent_services_value())
        }
        (false, "/api/agent/contact-options") => {
            json_obj_reply(&crate::web_service::agent_contact_options_value())
        }
        (false, "/.well-known/api-catalog") => {
            serve_named_static(
                "static-web/.well-known/api-catalog",
                "application/linkset+json",
                "no-store, max-age=0",
                None,
            )
            .await
        }
        (false, "/docs/api") => {
            serve_named_static(
                "static-web/docs/api/index.html",
                "text/html; charset=utf-8",
                "no-store, max-age=0",
                Some(crate::web_service::BOT_HOME_CSP),
            )
            .await
        }
        (false, "/products/botguard.html") => Reply {
            location: Some("/".into()),
            ..plain(StatusCode::PERMANENT_REDIRECT, "")
        },
        // --- /me verdict ---
        (false, "/me") => {
            let mut server = server;
            server.sni_host =
                crate::web_service::request_sni_host(req.extensions(), req.uri(), req.headers());
            crate::web_service::apply_rdns(state, &mut server);
            crate::web_service::apply_behavior(state, &mut server, None);
            crate::web_service::apply_proxy_headers(&mut server, req.headers());
            crate::web_service::apply_fetch_metadata(&mut server, req.headers(), false);
            crate::web_service::apply_http_semantics(&mut server, req.headers(), false);
            crate::web_service::apply_page_then_me(state, &mut server, req, remote.ip());
            let verdict = bot_score::merge(server, None, false);
            crate::web_service::log_me_verdict(&verdict, false);
            json_reply(&verdict)
        }
        (true, "/me") => {
            let client = bot_score::ClientSignals::read(body);
            if let Some(refused) =
                crate::web_service::refuse_verdict_request(state, client.as_ref(), remote.ip())
            {
                return refused_reply(refused.status());
            }
            crate::web_service::note_report(
                state,
                client.as_ref().and_then(|c| c.hp_token.as_deref()),
            );
            // Token-keyed decoy summary (correct under NAT/multi-tab); the
            // server signals were computed with the IP-keyed fallback above.
            let mut server = server;
            // Only here, as TCP judges its HTTP/2 preface only in `me_post`.
            server.h3 = req
                .extensions()
                .get::<crate::h3_tap::H3Tap>()
                .and_then(crate::h3_tap::H3Tap::print);
            server.apply_honeypot(crate::web_service::honeypot_summary(
                state,
                client.as_ref(),
                remote.ip(),
            ));
            crate::web_service::apply_udp_egress(state, &mut server);
            server.sni_host =
                crate::web_service::request_sni_host(req.extensions(), req.uri(), req.headers());
            crate::web_service::apply_rdns(state, &mut server);
            crate::web_service::apply_dns_leak(
                state,
                &mut server,
                client.as_ref().and_then(|c| c.hp_token.as_deref()),
            );
            let live = client.as_ref().is_some_and(|c| c.live);
            let behavior_token = client
                .as_ref()
                .and_then(|c| c.hp_token.as_deref())
                .filter(|t| state.honeypot.valid_token_for_ip(t, remote.ip()));
            // Live re-POSTs stay out of the series, as in `me_post`.
            if let Some(token) = behavior_token
                && !live
            {
                state
                    .behavior
                    .record_session(token, crate::behavior::now_us());
            }
            crate::web_service::apply_behavior(state, &mut server, behavior_token);
            crate::web_service::apply_proxy_headers(&mut server, req.headers());
            crate::web_service::apply_fetch_metadata(&mut server, req.headers(), true);
            crate::web_service::apply_http_semantics(&mut server, req.headers(), true);
            // Over HTTP/3 the axum WS-RTT plumbing is bypassed, so wire the
            // token-keyed app-RTT measurement in here too (else the relay/tunnel
            // signal never reaches the /me scorer for a browser that upgraded to h3).
            crate::web_service::apply_app_rtt(
                state,
                &mut server,
                client.as_ref().and_then(|c| c.hp_token.as_deref()),
            );
            // Not on a live re-POST: its /ws handshake copies may have aged
            // out (`AppRttRecord::tcp_fresh`), and the QUIC RTT must not judge
            // in place of handshakes that agreed. A first POST that late is
            // held off by `ws_tcp_window`.
            if !live {
                crate::web_service::apply_quic_rtt(&mut server, req.extensions());
            }
            let verdict = bot_score::merge(server, client.as_ref(), true);
            state
                .guard
                .note_me(state, client.as_ref(), &verdict, remote.ip());
            crate::web_service::note_me_mss(state, &verdict, live);
            crate::web_service::log_me_verdict(&verdict, live);
            if let Some(token) = client
                .as_ref()
                .and_then(|c| c.hp_token.as_deref())
                .filter(|_| !live)
            {
                crate::web_service::pair_verdicts(
                    state,
                    token,
                    remote.ip(),
                    crate::honeypot::Scorer::Me,
                    crate::web_service::me_brief(&verdict),
                );
            }
            json_reply(&verdict)
        }
        // --- v21 fingerprint/risk endpoints (must also work over h3, since a
        //     real browser using HTTP/3 POSTs the observation over this path). ---
        (false, "/api/fp/server-observed") => {
            if !state.fp_cfg.telemetry_enabled {
                return json_obj_reply(&serde_json::json!({"telemetry_disabled": true}));
            }
            let so = crate::web_service::server_observed(
                state,
                remote,
                Version::HTTP_3,
                quic_dcid,
                req.headers(),
            );
            json_obj_reply(&serde_json::json!({
                "server_observed": so,
                "js_collection_enabled": state.fp_cfg.js_collection_enabled,
                "notice_version": state.fp_cfg.salt_version,
            }))
        }
        (false, "/api/fp/debug") => {
            let want = std::env::var("FP_DEBUG_TOKEN").ok();
            if !crate::web_service::fp_debug_authorized(want.as_deref(), req.headers()) {
                return forbidden("debug disabled");
            }
            let so = crate::web_service::server_observed(
                state,
                remote,
                Version::HTTP_3,
                quic_dcid,
                req.headers(),
            );
            json_obj_reply(&crate::web_service::fp_debug_value(state, &so))
        }
        (true, "/api/fp/client-observed") => json_obj_reply(&serde_json::json!({
            "received": state.fp_cfg.telemetry_enabled,
            "js_collection_enabled": state.fp_cfg.js_collection_enabled,
        })),
        (true, "/api/fp/observation") => {
            if !state.fp_cfg.telemetry_enabled {
                return json_obj_reply(&serde_json::json!({"telemetry_disabled": true}));
            }
            let Ok(cli) = serde_json::from_slice::<crate::fp_v21::ClientObserved>(body) else {
                return bad_request("invalid JSON observation");
            };
            if let Some(token) = cli.hp_token.as_deref()
                && state.honeypot.admit_post(token, remote.ip())
                    == crate::honeypot::Admission::OverBudget
            {
                return refused_reply(StatusCode::TOO_MANY_REQUESTS);
            }
            crate::web_service::note_report(state, cli.hp_token.as_deref());
            let mut so = crate::web_service::server_observed(
                state,
                remote,
                Version::HTTP_3,
                quic_dcid,
                req.headers(),
            );
            so.json_content_type_invalid = !req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
                });
            (so.fetch_metadata_missing, so.fetch_metadata_conflict) =
                crate::web_service::fetch_metadata_flags(req.headers(), true);
            crate::web_service::apply_transport_observed(
                &mut so,
                req.extensions(),
                req.uri(),
                req.headers(),
            );
            // Same as the axum observation path: fold in the token-keyed WS app-RTT
            // (over h3 there is no TCP handshake, so `build` uses the per-IP baseline).
            crate::web_service::apply_app_rtt_observed(state, &mut so, cli.hp_token.as_deref());
            crate::web_service::apply_quic_rtt_observed(&mut so, req.extensions());
            crate::web_service::apply_dns_leak_observed(state, &mut so, cli.hp_token.as_deref());
            crate::web_service::apply_decoys_observed(
                state,
                &mut so,
                cli.hp_token.as_deref(),
                remote.ip(),
            );
            let obs = crate::fp_v21::build(&state.fp_cfg, &so, &cli, &state.fp_temporal);
            state.guard.note_v21(state, &cli, &obs, remote.ip());
            crate::web_service::log_risk_decision(&so, &obs);
            if let Some(token) = cli.hp_token.as_deref() {
                crate::web_service::pair_verdicts(
                    state,
                    token,
                    remote.ip(),
                    crate::honeypot::Scorer::V21,
                    crate::web_service::v21_brief(&so, &obs),
                );
            }
            json_obj_reply(&serde_json::to_value(&obs).unwrap_or_else(|_| serde_json::json!({})))
        }
        // --- public diagnostic page ---
        (false, path)
            if state.public_check_path.as_deref()
                == Some(if path == "/index.html" { "/" } else { path }) =>
        {
            let mut server = server;
            (
                server.fetch_metadata_missing,
                server.fetch_metadata_conflict,
            ) = crate::web_service::page_fetch_metadata_flags(req.headers());
            let verdict = bot_score::merge(server.clone(), None, false);
            // Start the reverse lookup now; `/me` reads it seconds later.
            state
                .rdns
                .lookup(crate::web_service::canonical_ip(remote.ip()));
            let (token, decoys) = state.honeypot.issue_page(remote.ip());
            state.honeypot.served_over_h3(&token);
            crate::web_service::watch_page(
                state,
                &token,
                remote.ip(),
                server,
                req.extensions(),
                req.uri(),
                req.headers(),
            );
            let html = crate::web_service::home_html(
                &verdict,
                &token,
                &decoys,
                &crate::web_service::turn_attrs(state, &token),
                state.dns_name(&token).as_deref(),
                state.guard.public_base(),
            );
            Reply {
                status: StatusCode::OK,
                content_type: "text/html; charset=utf-8".to_owned(),
                cache_control: "no-store, max-age=0",
                csp: Some(crate::web_service::BOT_HOME_CSP),
                set_cookie: None,
                location: None,
                body: html.into_bytes(),
            }
        }
        (false, "/") => plain(StatusCode::OK, crate::web_service::VERIFIER_LANDING),
        // --- static subresources (probe JS, etc.) ---
        (false, _) => serve_static(path).await,
        // POST to anything else
        _ => method_not_allowed(),
    }
}

fn json_reply(verdict: &bot_score::MeVerdict) -> Reply {
    let body = serde_json::to_vec(verdict).unwrap_or_else(|_| b"{}".to_vec());
    Reply {
        status: StatusCode::OK,
        content_type: "application/json".to_owned(),
        cache_control: "no-store, max-age=0",
        csp: None,
        set_cookie: None,
        location: None,
        body,
    }
}

/// Serialize an arbitrary JSON value into a no-store h3 reply.
fn json_obj_reply(value: &serde_json::Value) -> Reply {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Reply {
        status: StatusCode::OK,
        content_type: "application/json".to_owned(),
        cache_control: "no-store, max-age=0",
        csp: None,
        set_cookie: None,
        location: None,
        body,
    }
}

/// Serve a file from `static-web/` over h3. Mirrors what `ServeDir` does on the
/// TCP side for the handful of subresources the page pulls.
async fn serve_static(path: &str) -> Reply {
    match safe_static_path(path) {
        Some(p) => match tokio::fs::read(&p).await {
            Ok(bytes) => {
                let content_type = mime_guess::from_path(&p)
                    .first_or_octet_stream()
                    .to_string();
                let html = content_type.starts_with("text/html");
                Reply {
                    status: StatusCode::OK,
                    content_type,
                    cache_control: if html {
                        "no-store, max-age=0"
                    } else {
                        "public, max-age=3600"
                    },
                    csp: html.then_some(crate::web_service::BOT_HOME_CSP),
                    set_cookie: None,
                    location: None,
                    body: bytes,
                }
            }
            Err(_) => not_found(),
        },
        None => not_found(),
    }
}

async fn serve_named_static(
    path: &str,
    content_type: &str,
    cache_control: &'static str,
    csp: Option<&'static str>,
) -> Reply {
    match tokio::fs::read(path).await {
        Ok(bytes) => Reply {
            status: StatusCode::OK,
            content_type: content_type.to_owned(),
            cache_control,
            csp,
            set_cookie: None,
            location: None,
            body: bytes,
        },
        Err(_) => not_found(),
    }
}

/// Parse `/h/<token>/<n>.bmp` → (token, n) for the h3 honeypot path.
fn parse_honeypot_path(path: &str) -> Option<(String, u8)> {
    let rest = path.strip_prefix("/h/")?;
    let (token, file) = rest.split_once('/')?;
    let n: u8 = file.strip_suffix(".bmp")?.parse().ok()?;
    if token.is_empty() || !(1..=crate::honeypot::MAX_TILES).contains(&n) {
        return None;
    }
    Some((token.to_owned(), n))
}

/// A refused verdict request (see `web_service::refuse_verdict_request`).
fn refused_reply(status: StatusCode) -> Reply {
    plain(
        status,
        if status == StatusCode::GONE {
            "page token expired; reload to re-scan"
        } else {
            "page token spent its verdict budget; reload to re-scan"
        },
    )
}

fn plain(status: StatusCode, text: &str) -> Reply {
    Reply {
        status,
        content_type: "text/plain; charset=utf-8".to_owned(),
        cache_control: "no-store",
        csp: None,
        set_cookie: None,
        location: None,
        body: text.into(),
    }
}

fn not_found() -> Reply {
    plain(StatusCode::NOT_FOUND, "not found")
}

fn payload_too_large() -> Reply {
    plain(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")
}

fn bad_request(message: &str) -> Reply {
    plain(StatusCode::BAD_REQUEST, message)
}

fn forbidden(message: &str) -> Reply {
    plain(StatusCode::FORBIDDEN, message)
}

fn method_not_allowed() -> Reply {
    plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

/// Map a request path to a file under `static-web/`, rejecting traversal.
fn safe_static_path(path: &str) -> Option<PathBuf> {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let rel = path.trim_start_matches('/');
    if rel.is_empty() || rel.split('/').any(|seg| seg == ".." || seg == ".") {
        return None;
    }
    Some(Path::new("static-web").join(rel))
}

// ---- PEM loading (rustls 0.23 pki-types) ----

fn load_certs(path: &str) -> anyhow::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let certs =
        rustls::pki_types::CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates in {path}");
    }
    Ok(certs)
}

fn load_key(path: &str) -> anyhow::Result<rustls::pki_types::PrivateKeyDer<'static>> {
    Ok(rustls::pki_types::PrivateKeyDer::from_pem_file(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(acks: u64, min_ms: u64, smoothed_ms: u64) -> quinn::ConnectionStats {
        let mut s = quinn::ConnectionStats::default();
        s.frame_rx.acks = acks;
        s.path.min_rtt = Duration::from_millis(min_ms);
        s.path.rtt = Duration::from_millis(smoothed_ms);
        s
    }

    #[test]
    fn the_quic_rtt_needs_acks_and_a_post_handshake_minimum() {
        let hs = Duration::from_millis;
        let rtt = |acks, min, smoothed, handshake| {
            QuicRtt::from_stats(&stats(acks, min, smoothed), hs(handshake)).map(QuicRtt::ms)
        };
        assert_eq!(
            QuicRtt::from_stats(&quinn::ConnectionStats::default(), hs(40)),
            None
        );
        // The handshake's few ACK frames are not enough.
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS - 1, 30, 31, 40), None);
        // No sample yet: quinn still reports its initial RTT.
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS, 333, 333, 333), None);
        // The minimum is still the handshake's, where a forged Initial ACK
        // would stay.
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS, 40, 41, 40), None);
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS, 39, 55, 40), Some((39.0, 55.0)));
        // No handshake sample: any first sample is post-handshake.
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS, 400, 410, 333), Some((400.0, 410.0)));
        // The smoothed value never reads below the minimum.
        assert_eq!(rtt(QUIC_RTT_MIN_ACKS, 39, 38, 40), Some((39.0, 39.0)));
    }

    /// Accepts any certificate: the test's server has a fresh key and no
    /// certificate worth checking.
    #[derive(Debug)]
    struct AnyCert;

    impl rustls::client::danger::ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ED25519]
        }
    }

    /// A loopback listener with a fresh Ed25519 key that serves each
    /// connection it accepts with `handle_connection`, and an h3 client
    /// config that trusts it.
    fn listener(state: &AppState) -> (SocketAddr, quinn::ClientConfig) {
        listener_until(state, Box::leak(Box::new(Semaphore::new(0))))
    }

    fn listener_until(
        state: &AppState,
        closing: &'static Semaphore,
    ) -> (SocketAddr, quinn::ClientConfig) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        // An Ed25519 PKCS#8 v1 key: a fixed prefix and a random seed.
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        pkcs8.extend_from_slice(&seed);
        let key = rustls::crypto::aws_lc_rs::sign::any_eddsa_type(
            &rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8),
        )
        .unwrap();
        let certified = rustls::sign::CertifiedKey::new(
            vec![rustls::pki_types::CertificateDer::from(vec![0x30, 0x00])],
            key,
        );
        let tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        let server =
            quinn::Endpoint::server(quic_config(tls).unwrap(), "127.0.0.1:0".parse().unwrap())
                .unwrap();
        let server_addr = server.local_addr().unwrap();
        let state = state.clone();
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(incoming, state, closing).await;
                });
            }
        });
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        (server_addr, config)
    }

    /// A client that sends from an address it cannot receive at: right behind
    /// its Finished, before the listener's task sees the handshake done, a
    /// relay sends its datagrams to the listener from a second address and
    /// drops what the listener sends there, so quinn's path
    /// challenge is never answered. Before the challenge is answered quinn
    /// already reports the new address; the request is judged by the
    /// handshake's, and the client still reads the answer once it sends from
    /// its own address again.
    #[tokio::test]
    async fn a_request_from_an_unvalidated_address_is_judged_by_the_handshake_one() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::net::UdpSocket;
        let wait = Duration::from_secs(10);

        let state = AppState::for_tests();
        let (server_addr, config) = listener(&state);

        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let client_addr = client.local_addr().unwrap();
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let own = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let forged = Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap());
        let handshake_ip = own.local_addr().unwrap().ip();
        let forging = Arc::new(AtomicBool::new(false));
        let answered = Arc::new(AtomicBool::new(false));
        let sent_to_forged = Arc::new(AtomicUsize::new(0));
        {
            let (front, own, forged, forging, answered) = (
                front.clone(),
                own.clone(),
                forged.clone(),
                forging.clone(),
                answered.clone(),
            );
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                let mut held = Vec::new();
                let mut finished = false;
                while let Ok(n) = front.recv(&mut buf).await {
                    let long_header = buf[0] & 0x80 != 0;
                    if !finished && long_header && answered.load(Ordering::SeqCst) {
                        held.push(buf[..n].to_vec());
                        continue;
                    }
                    if !long_header && !finished {
                        finished = true;
                        forging.store(true, Ordering::SeqCst);
                        for datagram in held.drain(..) {
                            own.try_send_to(&datagram, server_addr).unwrap();
                        }
                    }
                    let via = if forging.load(Ordering::SeqCst) {
                        &forged
                    } else {
                        &own
                    };
                    via.try_send_to(&buf[..n], server_addr).unwrap();
                }
            });
        }
        {
            let (front, own) = (front.clone(), own.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok(n) = own.recv(&mut buf).await {
                    answered.store(true, Ordering::SeqCst);
                    let _ = front.send_to(&buf[..n], client_addr).await;
                }
            });
        }
        {
            let sent_to_forged = sent_to_forged.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while forged.recv(&mut buf).await.is_ok() {
                    sent_to_forged.fetch_add(1, Ordering::SeqCst);
                }
            });
        }

        let conn = tokio::time::timeout(
            wait,
            client
                .connect_with(config, front.local_addr().unwrap(), "localhost")
                .unwrap(),
        )
        .await
        .expect("the handshake")
        .unwrap();
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move { driver.wait_idle().await });

        let req = http::Request::get("https://localhost/me")
            .header(header::USER_AGENT, "curl/8.14.1")
            .body(())
            .unwrap();
        let mut stream = send.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        // `route` marks the address it judges the request by, and quinn sends
        // to the forged address only once it took it for the client's.
        tokio::time::timeout(wait, async {
            while state.h3_seen.is_empty() || sent_to_forged.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the request handled after quinn moved to the forged address");
        let marked: Vec<_> = state.h3_seen.iter().map(|e| *e.key()).collect();
        assert_eq!(marked, [handshake_ip]);

        forging.store(false, Ordering::SeqCst);
        let response = tokio::time::timeout(wait, stream.recv_response())
            .await
            .expect("the answer")
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = Vec::new();
        while let Some(chunk) = tokio::time::timeout(wait, stream.recv_data())
            .await
            .expect("the body")
            .unwrap()
        {
            body.extend_from_slice(chunk.chunk());
        }
        let verdict: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(verdict["server"]["ip"], handshake_ip.to_string());
    }

    /// `HeaderMap` panics above 24,576 names, and a panic ends the service.
    #[tokio::test]
    async fn a_request_with_countless_headers_is_refused() {
        let wait = Duration::from_secs(10);
        let mut state = AppState::for_tests();
        let waf = crate::waf::Waf::new("http://127.0.0.1:1", b"key", Default::default()).unwrap();
        let live = crate::gate::Live {
            allow_paths: vec!["/".into()],
            ..Default::default()
        };
        state.guard = Arc::new(crate::guard::Guard::of(waf, live));
        let (server_addr, config) = listener(&state);
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = client
            .connect_with(config, server_addr, "localhost")
            .unwrap();
        let conn = timeout(wait, connecting).await.unwrap().unwrap();
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move { driver.wait_idle().await });
        for (names, status) in [(24_572, 431), (100, 502)] {
            let mut req = http::Request::get("https://localhost/a").body(()).unwrap();
            for n in 0..names {
                let name = header::HeaderName::try_from(format!("a{n}")).unwrap();
                req.headers_mut().insert(name, "".parse().unwrap());
            }
            let mut stream = send.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let response = timeout(wait, stream.recv_response()).await.unwrap();
            assert_eq!(response.unwrap().status(), status, "{names}");
        }
        // An upload that never begins ends as well.
        let req = http::Request::post("https://localhost/a").body(()).unwrap();
        let mut stream = send.send_request(req).await.unwrap();
        let reset = timeout(wait, stream.recv_response()).await.unwrap();
        assert!(reset.is_err(), "{reset:?}");
    }

    #[tokio::test]
    async fn a_node_that_stops_finishes_the_requests_of_a_connection() {
        let wait = Duration::from_secs(10);
        let closing: &'static Semaphore = Box::leak(Box::new(Semaphore::new(0)));
        let (server_addr, config) = listener_until(&AppState::for_tests(), closing);
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connecting = client
            .connect_with(config, server_addr, "localhost")
            .unwrap();
        let conn = timeout(wait, connecting).await.unwrap().unwrap();
        let quic = conn.clone();
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        tokio::spawn(async move { driver.wait_idle().await });
        let post = || http::Request::post("https://localhost/me").body(());
        let mut stream = send.send_request(post().unwrap()).await.unwrap();
        stream.send_data(Bytes::from("{")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        closing.close();
        tokio::time::sleep(Duration::from_millis(300)).await;
        // From a client that has not read the GOAWAY yet: GET https://localhost/
        let (mut late, mut answer) = quic.open_bi().await.unwrap();
        late.write_all(b"\x01\x10\0\0\xd1\xd7\xc1\x50\x09localhost")
            .await
            .unwrap();
        let answer = timeout(wait, answer.read(&mut [0; 9])).await.unwrap();
        let refused = h3::error::Code::H3_REQUEST_REJECTED.value();
        let reset = quinn::ReadError::Reset(refused.try_into().unwrap());
        assert_eq!(answer, Err(reset));
        stream.finish().await.unwrap();
        let answer = timeout(wait, stream.recv_response()).await.unwrap();
        assert!(answer.is_ok(), "{answer:?}");
    }

    /// Every request of one QUIC connection carries that connection's requests
    /// so far: curl_cffi's `GET /` then `GET /me` navigation on one connection
    /// is judged, and fires; a navigation on another connection, which was
    /// served no page, is not.
    #[tokio::test]
    async fn a_navigation_after_the_page_on_one_quic_connection_is_judged() {
        type Send = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
        const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36";
        let wait = Duration::from_secs(10);
        let state = AppState::for_tests();
        let (server_addr, config) = listener(&state);
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let connect = || {
            let connecting = client
                .connect_with(config.clone(), server_addr, "localhost")
                .unwrap();
            async move {
                let conn = tokio::time::timeout(wait, connecting)
                    .await
                    .expect("the handshake")
                    .unwrap();
                let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
                tokio::spawn(async move { driver.wait_idle().await });
                send
            }
        };
        async fn navigate(send: &mut Send, path: &str) {
            let req = http::Request::get(format!("https://localhost{path}"))
                .header(header::USER_AGENT, CHROME)
                .header("sec-fetch-site", "none")
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", "document")
                .body(())
                .unwrap();
            let mut stream = send.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let response = stream.recv_response().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            while stream.recv_data().await.unwrap().is_some() {}
        }
        let mut page = connect().await;
        for path in ["/", "/me"] {
            tokio::time::timeout(wait, navigate(&mut page, path))
                .await
                .expect("the answer");
        }
        let line = crate::web_service::LOGGED_ME_VERDICT
            .take()
            .expect("the navigation's me_verdict line");
        assert!(line.contains(" proto=h3 "), "{line}");
        assert!(
            line.ends_with(" shadow=page_then_me:1 get=1 ua=chromium"),
            "{line}"
        );
        let mut other = connect().await;
        tokio::time::timeout(wait, navigate(&mut other, "/me"))
            .await
            .expect("the answer");
        assert_eq!(crate::web_service::LOGGED_ME_VERDICT.take(), None);
    }

    /// A POST whose stream breaks off before its end is reset, not answered, so
    /// it cannot spend a one-time code or log a verdict; the client keeps its
    /// connection.
    #[tokio::test]
    async fn a_request_cut_off_in_its_body_is_not_judged() {
        type Send = h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>;
        async fn ping(send: &mut Send) {
            let req = http::Request::head("https://localhost/ping")
                .body(())
                .unwrap();
            let mut stream = send.send_request(req).await.unwrap();
            stream.finish().await.unwrap();
            let length = stream.recv_response().await.unwrap().headers()["content-length"].clone();
            let body = stream.recv_data().await.unwrap();
            assert!(length != "0" && body.is_none(), "a HEAD reply has no body");
        }
        let state = AppState::for_tests();
        let (server_addr, config) = listener(&state);
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            let conn = client
                .connect_with(config, server_addr, "localhost")
                .unwrap()
                .await
                .unwrap();
            let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            tokio::spawn(async move { driver.wait_idle().await });
            for cut_off in [true, false] {
                let req = http::Request::post("https://localhost/me")
                    .header(header::USER_AGENT, "curl/8.14.1")
                    .body(())
                    .unwrap();
                let mut stream = send.send_request(req).await.unwrap();
                stream.send_data(Bytes::from_static(b"{}")).await.unwrap();
                // An answered ping: the listener has read what came before it.
                ping(&mut send).await;
                if cut_off {
                    stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    let reset = stream.recv_response().await.unwrap_err();
                    assert!(
                        matches!(
                            reset,
                            h3::error::StreamError::RemoteTerminate {
                                code: h3::error::Code::H3_REQUEST_INCOMPLETE,
                                ..
                            }
                        ),
                        "{reset:?}"
                    );
                } else {
                    stream.finish().await.unwrap();
                    stream.recv_response().await.unwrap();
                }
                let judged = crate::web_service::LOGGED_ME_VERDICT.take().is_some();
                assert_eq!(judged, !cut_off);
            }
        })
        .await
        .expect("the answers");
    }
}
