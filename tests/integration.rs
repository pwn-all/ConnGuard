//! End-to-end tests for the asset-completion signal, exercising the real axum
//! middleware via `tower::ServiceExt::oneshot` and driving response bodies the
//! way different clients would (read all / read headers only / read a prefix /
//! reset the stream).
//!
//! The scenarios are numbered 1-9 below.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::{
    body::Body,
    response::Response,
    routing::get,
    Router,
};
use bytes::Bytes;
use http::{header, Request, StatusCode, Version};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tower::ServiceExt;

use botdetector::middleware::track_assets;
use botdetector::score::ReasonCode;
use botdetector::store::{BotSignalStore, InMemoryStore};
use botdetector::{score_asset_signal, TrackingContext};

// --- a test body that emits a scripted sequence of data chunks / errors ---

#[derive(Debug)]
struct TestErr(&'static str);
impl std::fmt::Display for TestErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for TestErr {}

struct TestBody {
    items: VecDeque<Result<Bytes, TestErr>>,
}
impl TestBody {
    fn ok(chunks: Vec<usize>) -> Self {
        TestBody {
            items: chunks
                .into_iter()
                .map(|n| Ok(Bytes::from(vec![b'x'; n])))
                .collect(),
        }
    }
    fn ok_then_err(chunks: Vec<usize>, err: &'static str) -> Self {
        let mut items: VecDeque<_> = chunks
            .into_iter()
            .map(|n| Ok(Bytes::from(vec![b'x'; n])))
            .collect();
        items.push_back(Err(TestErr(err)));
        TestBody { items }
    }
}
impl HttpBody for TestBody {
    type Data = Bytes;
    type Error = TestErr;
    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match this.items.pop_front() {
            Some(Ok(b)) => Poll::Ready(Some(Ok(Frame::data(b)))),
            Some(Err(e)) => Poll::Ready(Some(Err(e))),
            None => Poll::Ready(None),
        }
    }
}

fn asset_response(content_length: Option<u64>, body: TestBody) -> Response {
    let mut b = Response::builder().status(StatusCode::OK);
    if let Some(len) = content_length {
        b = b.header(header::CONTENT_LENGTH, len);
    }
    b.body(Body::new(body)).unwrap()
}

const IMG_LEN: u64 = 532_144;

/// Fresh store + router per test (isolated sessions).
fn app() -> (Router, Arc<InMemoryStore>) {
    let store = Arc::new(InMemoryStore::new());
    let dyn_store: Arc<dyn BotSignalStore> = store.clone();
    let ctx = TrackingContext::new(dyn_store);

    let router = Router::new()
        // full image, single chunk == content length
        .route(
            "/static/full.jpg",
            get(|| async { asset_response(Some(IMG_LEN), TestBody::ok(vec![IMG_LEN as usize])) }),
        )
        // image delivered in many small chunks (for partial reads)
        .route(
            "/static/multi.png",
            get(|| async {
                asset_response(Some(IMG_LEN), TestBody::ok(vec![8192; (IMG_LEN as usize) / 8192]))
            }),
        )
        // chunked, unknown length, clean finish
        .route(
            "/static/chunked.gif",
            get(|| async { asset_response(None, TestBody::ok(vec![4096, 4096, 4096])) }),
        )
        // known length but the write fails with broken pipe
        .route(
            "/static/pipe.jpg",
            get(|| async {
                asset_response(Some(IMG_LEN), TestBody::ok_then_err(vec![8192], "broken pipe"))
            }),
        )
        // h2 RST_STREAM mid-body
        .route(
            "/static/h2.jpg",
            get(|| async {
                asset_response(
                    Some(IMG_LEN),
                    TestBody::ok_then_err(vec![8192], "stream error: stream reset: RST_STREAM"),
                )
            }),
        )
        // h3 RESET_STREAM mid-body
        .route(
            "/static/h3.jpg",
            get(|| async {
                asset_response(
                    Some(IMG_LEN),
                    TestBody::ok_then_err(vec![8192], "RESET_STREAM received from peer"),
                )
            }),
        )
        .route("/api/data", get(|| async { "{\"ok\":true}" }))
        .layer(axum::middleware::from_fn_with_state(ctx.clone(), track_assets))
        .with_state(ctx);

    (router, store)
}

fn req(path: &str, version: Version, session: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .version(version)
        .header(header::COOKIE, format!("sid={session}"))
        .body(Body::empty())
        .unwrap()
}

async fn send(router: &Router, r: Request<Body>) -> Response {
    router.clone().oneshot(r).await.unwrap()
}

// 1. Client downloads a JPG fully -> completed = true.
#[tokio::test]
async fn full_download_completes() {
    let (app, store) = app();
    let resp = send(&app, req("/static/full.jpg", Version::HTTP_11, "s1")).await;
    // Read the whole body, like a real browser loading the image.
    let _ = resp.into_body().collect().await.unwrap();

    let s = store.get_asset_stats("s1").await;
    assert_eq!(s.requested_assets, 1);
    assert_eq!(s.completed_assets, 1);
    assert_eq!(s.aborted_assets, 0);
    assert!((s.asset_completion_rate - 1.0).abs() < 1e-6);
}

// 2. Client reads only headers and closes -> early_abort = true.
#[tokio::test]
async fn headers_only_is_abort() {
    let (app, store) = app();
    let resp = send(&app, req("/static/full.jpg", Version::HTTP_11, "s2")).await;
    // Drop the body without reading any frame.
    drop(resp.into_body());

    let s = store.get_asset_stats("s2").await;
    assert_eq!(s.aborted_assets, 1);
    assert_eq!(s.completed_assets, 0);
    assert_eq!(s.headers_only_assets, 1);
}

// 3. Client reads only the first N bytes -> completion_ratio < 1.
#[tokio::test]
async fn partial_read_ratio_below_one() {
    let (app, store) = app();
    let resp = send(&app, req("/static/multi.png", Version::HTTP_11, "s3")).await;
    let mut body = resp.into_body();
    // Pull a single 8 KiB frame, then disconnect.
    let frame = body.frame().await.unwrap().unwrap();
    assert!(frame.is_data());
    drop(body);

    let s = store.get_asset_stats("s3").await;
    assert_eq!(s.aborted_assets, 1);
    assert!(s.total_bytes_sent < IMG_LEN);
    assert!(s.byte_completion_rate < 1.0);
}

// 4. Several unfinished images -> bot score rises (MultipleAssetAborts +
//    ImageEarlyAbort + LowImageCompletionRate).
#[tokio::test]
async fn multiple_aborts_raise_score() {
    let (app, store) = app();
    for _ in 0..3 {
        let resp = send(&app, req("/static/full.jpg", Version::HTTP_11, "s4")).await;
        drop(resp.into_body()); // abort each
    }
    let s = store.get_asset_stats("s4").await;
    assert_eq!(s.aborted_assets, 3);
    let scored = score_asset_signal(&s);
    assert!(scored.reasons.contains(&ReasonCode::MultipleAssetAborts));
    assert!(scored.reasons.contains(&ReasonCode::ImageEarlyAbort));
    assert!(scored.reasons.contains(&ReasonCode::LowImageCompletionRate));
    assert!(scored.score >= 30, "score was {}", scored.score);
}

// 5. API request without any static assets -> DirectApiAccessWithoutAssets.
#[tokio::test]
async fn api_only_flags_direct_access() {
    let (app, store) = app();
    let resp = send(&app, req("/api/data", Version::HTTP_11, "s5")).await;
    let _ = resp.into_body().collect().await.unwrap();

    let s = store.get_asset_stats("s5").await;
    assert_eq!(s.requested_assets, 0);
    assert_eq!(s.requested_api, 1);
    let scored = score_asset_signal(&s);
    assert!(scored.reasons.contains(&ReasonCode::DirectApiAccessWithoutAssets));
    assert_eq!(scored.score, 15);
}

// 6. Unknown content-length + normal stream end -> completed.
#[tokio::test]
async fn unknown_length_completes() {
    let (app, store) = app();
    let resp = send(&app, req("/static/chunked.gif", Version::HTTP_11, "s6")).await;
    assert!(resp.headers().get(header::CONTENT_LENGTH).is_none());
    let _ = resp.into_body().collect().await.unwrap();

    let s = store.get_asset_stats("s6").await;
    assert_eq!(s.completed_assets, 1);
    assert_eq!(s.aborted_assets, 0);
    assert_eq!(s.total_bytes_sent, 12_288);
}

// 7. Known content-length + broken pipe -> early_abort.
#[tokio::test]
async fn broken_pipe_is_abort() {
    let (app, store) = app();
    let resp = send(&app, req("/static/pipe.jpg", Version::HTTP_11, "s7")).await;
    // Draining the body surfaces the write error; the callback still fires.
    let _ = resp.into_body().collect().await;

    let s = store.get_asset_stats("s7").await;
    assert_eq!(s.aborted_assets, 1);
    assert_eq!(s.completed_assets, 0);
}

// 8. HTTP/2 RST_STREAM on an asset -> H2StreamResetOnAsset.
#[tokio::test]
async fn h2_reset_flags_reason() {
    let (app, store) = app();
    let resp = send(&app, req("/static/h2.jpg", Version::HTTP_2, "s8")).await;
    let _ = resp.into_body().collect().await;

    let s = store.get_asset_stats("s8").await;
    assert_eq!(s.h2_stream_resets, 1);
    let scored = score_asset_signal(&s);
    assert!(scored.reasons.contains(&ReasonCode::H2StreamResetOnAsset));
}

// 9. HTTP/3 RESET_STREAM on an asset -> H3StreamResetOnAsset.
#[tokio::test]
async fn h3_reset_flags_reason() {
    let (app, store) = app();
    let resp = send(&app, req("/static/h3.jpg", Version::HTTP_3, "s9")).await;
    let _ = resp.into_body().collect().await;

    let s = store.get_asset_stats("s9").await;
    assert_eq!(s.h3_stream_resets, 1);
    let scored = score_asset_signal(&s);
    assert!(scored.reasons.contains(&ReasonCode::H3StreamResetOnAsset));
}
