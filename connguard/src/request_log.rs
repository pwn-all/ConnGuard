//! Emergency request evidence, enabled by REQUEST_LOG_PATH.
use axum::{body::Body, extract::ConnectInfo, middleware::Next, response::Response};
use base64::Engine;
use http::{Request, StatusCode, header};
use serde_json::json;
use std::{
    io::{Read, Seek, Write},
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

static LOG: OnceLock<std::sync::mpsc::SyncSender<String>> = OnceLock::new();
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static DROPPED: AtomicU64 = AtomicU64::new(0);
const MAX_BODY: usize = 12 * 1024 * 1024;

pub fn init() -> std::io::Result<()> {
    let Some(path) = std::env::var_os("REQUEST_LOG_PATH") else {
        return Ok(());
    };
    let (log, _) = rotating(path.into(), 1024, Arc::default())?;
    LOG.set(log).expect("request logger initialized twice");
    Ok(())
}

/// Lines sent here are appended to `path`, twenty files of 100 MB at most, with
/// `queue` messages waiting for a slow disk. The thread ends with its sender, or
/// when it cannot write; the lines it could not are added to `lost`.
pub(crate) fn rotating(
    path: std::path::PathBuf,
    queue: usize,
    lost: Arc<AtomicU64>,
) -> std::io::Result<(
    std::sync::mpsc::SyncSender<String>,
    std::thread::JoinHandle<()>,
)> {
    let mut file = open(&path)?;
    // A write the disk had no room for may have left half a line.
    let mut last = [b'\n'];
    if file.metadata()?.is_file() {
        let mut old = std::fs::File::open(&path)?;
        if old.seek(std::io::SeekFrom::End(-1)).is_ok() {
            let _ = old.read_exact(&mut last);
        }
    }
    // Written by the thread: a disk that is still full must not stop the start.
    let rest = (last != [b'\n']).then(|| "\n".to_owned());
    let (tx, rx) = std::sync::mpsc::sync_channel::<String>(queue);
    let writer = std::thread::spawn(move || {
        let mut size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let older = |n: u32| {
            let mut name = path.clone().into_os_string();
            name.push(format!(".{n}"));
            std::path::PathBuf::from(name)
        };
        let mut write = |line: &str| -> std::io::Result<()> {
            if size + line.len() as u64 > 100 * 1024 * 1024 {
                for n in (1..20).rev() {
                    let src = if n == 1 { path.clone() } else { older(n - 1) };
                    match std::fs::rename(src, older(n)) {
                        Ok(()) => (),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                        Err(e) => return Err(e),
                    }
                }
                file = open(&path)?;
                size = 0;
            }
            file.write_all(line.as_bytes())?;
            size += line.len() as u64;
            Ok(())
        };
        for line in rest.into_iter().chain(rx.iter()) {
            if let Err(e) = write(&line) {
                eprintln!("LOG_WRITE_FAILED {}: {e}", path.display());
                let gone = std::iter::once(line).chain(rx.try_iter());
                let gone = gone.map(|lines| lines.trim().lines().count() as u64).sum();
                lost.fetch_add(gone, Ordering::Relaxed);
                return;
            }
        }
    });
    Ok((tx, writer))
}

pub(crate) fn open(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
}

fn emit(mut value: serde_json::Value) {
    let Some(tx) = LOG.get() else { return };
    value["timestamp_ms"] = json!(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );
    value["pid"] = json!(std::process::id());
    let line = format!("{value}\n");
    // Keep an attack from blocking request workers on disk or unbounded memory.
    if tx.try_send(line).is_err() {
        let dropped = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped == 1 || dropped % 1000 == 0 {
            eprintln!("REQUEST_LOG_DROPPED total={dropped}");
        }
    }
}

pub fn start<B>(req: &Request<B>, peer: Option<SocketAddr>) -> u64 {
    // Authorization requests and redemption bodies are credentials. Never
    // capture them, even when emergency full-request logging is enabled.
    if LOG.get().is_none() || req.uri().path().starts_with("/guard/") {
        return 0;
    }
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let secret = [
        header::AUTHORIZATION,
        header::COOKIE,
        header::PROXY_AUTHORIZATION,
    ];
    let headers: Vec<_> = req.headers().iter().map(|(k, v)| {
        if secret.contains(k) {
            return json!({"name":k.as_str(), "bytes":v.len()});
        }
        json!({"name":k.as_str(), "value":String::from_utf8_lossy(v.as_bytes()), "value_base64":base64::engine::general_purpose::STANDARD.encode(v.as_bytes())})
    }).collect();
    emit(
        json!({"event":"request", "id":id, "peer":peer.map(|p|p.to_string()), "method":req.method().as_str(), "uri":req.uri().to_string(), "protocol":format!("{:?}", req.version()), "headers":headers}),
    );
    id
}

pub fn body_chunk(id: u64, offset: usize, body: &[u8]) {
    if id == 0 {
        return;
    }
    for (n, chunk) in body.chunks(16 * 1024).enumerate() {
        emit(
            json!({"event":"body", "id":id, "offset":offset + n * 16 * 1024, "text":String::from_utf8_lossy(chunk), "base64":base64::engine::general_purpose::STANDARD.encode(chunk)}),
        );
    }
}

pub fn body_end(id: u64, size: usize, complete: bool) {
    if id != 0 {
        emit(json!({"event":"body_end", "id":id, "bytes":size, "complete":complete}));
    }
}

pub fn finish(id: u64, status: StatusCode, elapsed: Instant) {
    if id != 0 {
        emit(
            json!({"event":"response", "id":id, "status":status.as_u16(), "duration_ms":elapsed.elapsed().as_millis()}),
        );
    }
}

pub async fn access(mut req: Request<Body>, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|p| p.0);
    let id = start(&req, peer);
    req.extensions_mut().insert(LogId(id));
    let started = Instant::now();
    let response = next.run(req).await;
    finish(id, response.status(), started);
    response
}

#[derive(Clone, Copy)]
struct LogId(u64);

pub async fn capture(req: Request<Body>, next: Next) -> Response {
    use axum::response::IntoResponse;
    use http_body::Body as _;
    let id = req.extensions().get::<LogId>().map(|v| v.0).unwrap_or(0);
    // Extended CONNECT carries the WebSocket stream; never consume it before upgrade.
    if id == 0 || req.method() == http::Method::CONNECT {
        return next.run(req).await;
    }
    let (parts, mut body) = req.into_parts();
    let mut bytes = Vec::new();
    while let Some(frame) =
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
    {
        let frame = match frame {
            Ok(frame) => frame,
            Err(_) => {
                body_end(id, bytes.len(), false);
                return StatusCode::BAD_REQUEST.into_response();
            }
        };
        if let Ok(data) = frame.into_data() {
            body_chunk(id, bytes.len(), &data);
            if bytes.len().saturating_add(data.len()) > MAX_BODY {
                body_end(id, bytes.len() + data.len(), false);
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
            bytes.extend_from_slice(&data);
        }
    }
    body_end(id, bytes.len(), true);
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn logging_preserves_body_and_status() {
        // Initialize directly: no process environment changes in a multithreaded test.
        let (tx, rx) = std::sync::mpsc::sync_channel(64);
        LOG.set(tx).unwrap();
        let app = axum::Router::new()
            .fallback(axum::routing::any(|body: String| async move {
                (StatusCode::CREATED, body)
            }))
            .layer(axum::middleware::from_fn(capture))
            .layer(axum::middleware::from_fn(access));
        let mut service = app;
        let response = tower::Service::call(
            &mut service,
            Request::builder()
                .method("POST")
                .uri("/unknown?x=1")
                .header("x-test", "a")
                .header("cookie", "__Host-cg_clearance=secret")
                .body(Body::from("hello\nworld"))
                .unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(
            axum::body::to_bytes(response.into_body(), 100)
                .await
                .unwrap(),
            "hello\nworld"
        );
        // The log is process-wide: requests of tests running alongside may
        // be in it too, so keep this request's events only.
        let all: Vec<serde_json::Value> = rx
            .try_iter()
            .map(|s| serde_json::from_str(&s).unwrap())
            .collect();
        let id = all
            .iter()
            .find(|e| e["uri"] == "/unknown?x=1")
            .map(|e| e["id"].clone())
            .expect("request event");
        assert!(all.iter().all(|e| !e.to_string().contains("clearance=")));
        let events: Vec<_> = all.into_iter().filter(|e| e["id"] == id).collect();
        assert_eq!(events[0]["uri"], "/unknown?x=1");
        assert_eq!(events[1]["text"], "hello\nworld");
        assert_eq!(events[2]["complete"], true);
        assert_eq!(events[3]["status"], 201);
    }
}
