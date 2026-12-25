//! `TrackedBody<B>`: an `http_body::Body` wrapper that counts the bytes the
//! server actually streams to the client and fires a completion callback when
//! the body ends — cleanly, with an error, or because it was dropped mid-flight
//! (client disconnect).
//!
//! This is the framework-agnostic heart of the module. It works with any
//! `http_body::Body` (axum, hyper, tonic, ...).

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Buf;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

use crate::asset::HttpProtocol;
use crate::event::AssetDownloadResult;
use crate::protocol::classify_body_error;

/// Callback invoked exactly once when the body terminates.
pub type CompleteFn = Arc<dyn Fn(AssetDownloadResult) + Send + Sync>;

pin_project! {
    pub struct TrackedBody<B> {
        #[pin]
        inner: B,
        content_length: Option<u64>,
        protocol: HttpProtocol,
        bytes_sent: u64,
        finished: bool,
        error_kind: Option<String>,
        on_complete: Option<CompleteFn>,
    }

    impl<B> PinnedDrop for TrackedBody<B> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            // Body dropped before `poll_frame` reached `Ready(None)`. This is
            // NOT always a client abort: hyper/h2 routinely skip the final
            // `poll_frame -> None` as an optimization once the inner body
            // reports `is_end_stream()` (e.g. a `Full`/`Bytes` body after its
            // single data frame, or any known-length body whose bytes have all
            // been written). Treating that as `client_closed_stream` would
            // mislabel ordinary, fully-delivered responses as early aborts — a
            // false-positive signal.
            //
            // The clean-end case is normally caught inside `poll_frame` (which
            // fires as soon as the inner body reports `is_end_stream()` after
            // its last data frame), so `finished` is usually set here. As a
            // fallback for bodies that never report `is_end_stream()`, treat a
            // known-length body whose bytes were all delivered as a completion,
            // not a client abort.
            if !*this.finished {
                let length_met = this
                    .content_length
                    .is_some_and(|len| *this.bytes_sent >= len);
                if !length_met && this.error_kind.is_none() {
                    *this.error_kind = Some("client_closed_stream".to_owned());
                }
                fire(*this.content_length, *this.bytes_sent, this.error_kind, this.on_complete);
            }
        }
    }
}

impl<B> TrackedBody<B> {
    pub fn new(
        inner: B,
        content_length: Option<u64>,
        protocol: HttpProtocol,
        on_complete: CompleteFn,
    ) -> Self {
        TrackedBody {
            inner,
            content_length,
            protocol,
            bytes_sent: 0,
            finished: false,
            error_kind: None,
            on_complete: Some(on_complete),
        }
    }
}

/// Build the result and invoke the callback at most once.
fn fire(
    content_length: Option<u64>,
    bytes_sent: u64,
    error_kind: &mut Option<String>,
    on_complete: &mut Option<CompleteFn>,
) {
    if let Some(cb) = on_complete.take() {
        let result = AssetDownloadResult::compute(bytes_sent, content_length, error_kind.take());
        cb(result);
    }
}

impl<B> Body for TrackedBody<B>
where
    B: Body,
    B::Data: Buf,
    B::Error: std::error::Error + 'static,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if *this.finished {
            return Poll::Ready(None);
        }
        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    *this.bytes_sent += data.remaining() as u64;
                }
                // Fire as soon as the inner body signals end-of-stream after this
                // frame. hyper/h2 often skip the terminating `poll_frame -> None`
                // once `is_end_stream()` is true, which would otherwise leave the
                // body to be dropped and mislabelled as a client abort. Catching
                // it here records the (completed) result at the right moment; the
                // `finished` guard keeps `fire` exactly-once.
                if this.inner.is_end_stream() {
                    *this.finished = true;
                    fire(*this.content_length, *this.bytes_sent, this.error_kind, this.on_complete);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                let class = classify_body_error(&err);
                *this.error_kind = Some(class.reason(*this.protocol));
                *this.finished = true;
                fire(*this.content_length, *this.bytes_sent, this.error_kind, this.on_complete);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                *this.finished = true;
                fire(*this.content_length, *this.bytes_sent, this.error_kind, this.on_complete);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished || self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    type Bytes = bytes::Bytes;

    fn capture() -> (CompleteFn, Arc<Mutex<Option<AssetDownloadResult>>>) {
        let slot = Arc::new(Mutex::new(None));
        let s = slot.clone();
        let cb: CompleteFn = Arc::new(move |r| {
            *s.lock().unwrap() = Some(r);
        });
        (cb, slot)
    }

    #[tokio::test]
    async fn full_read_completes() {
        let (cb, slot) = capture();
        let inner: Full<Bytes> = Full::new(Bytes::from(vec![0u8; 100]));
        let body = TrackedBody::new(inner, Some(100), HttpProtocol::H1, cb);
        let collected = body.collect().await.unwrap();
        assert_eq!(collected.to_bytes().len(), 100);
        let r = slot.lock().unwrap().clone().unwrap();
        assert!(r.completed && !r.early_abort);
        assert_eq!(r.bytes_sent, 100);
    }

    #[tokio::test]
    async fn dropped_before_read_is_abort() {
        let (cb, slot) = capture();
        let inner: Full<Bytes> = Full::new(Bytes::from(vec![0u8; 532_144]));
        let body = TrackedBody::new(inner, Some(532_144), HttpProtocol::H2, cb);
        drop(body); // client read only headers
        let r = slot.lock().unwrap().clone().unwrap();
        assert_eq!(r.bytes_sent, 0);
        assert!(r.early_abort && !r.completed);
        assert_eq!(r.error_kind.as_deref(), Some("client_closed_stream"));
    }

    #[tokio::test]
    async fn unknown_length_completes_on_clean_end() {
        let (cb, slot) = capture();
        let inner: Full<Bytes> = Full::new(Bytes::from(vec![0u8; 4096]));
        let body = TrackedBody::new(inner, None, HttpProtocol::H1, cb);
        let _ = body.collect().await.unwrap();
        let r = slot.lock().unwrap().clone().unwrap();
        assert!(r.completed);
        assert_eq!(r.bytes_sent, 4096);
    }

    #[tokio::test]
    async fn clean_end_not_flagged_when_final_none_poll_skipped() {
        // hyper/h2 may stop polling once the inner body reports
        // `is_end_stream()`, so the `poll_frame -> None` arm never runs and the
        // body is dropped with `finished == false`. A fully-delivered response
        // must NOT be mislabelled as `client_closed_stream` / early abort.
        let (cb, slot) = capture();
        let inner: Full<Bytes> = Full::new(Bytes::from(vec![7u8; 100]));
        let mut body = TrackedBody::new(inner, Some(100), HttpProtocol::H2, cb);
        // Pull exactly the single data frame (all 100 bytes), then drop without
        // ever polling for the terminating `None`.
        let frame = std::pin::Pin::new(&mut body).frame().await.unwrap().unwrap();
        assert!(frame.is_data());
        drop(body);

        let r = slot.lock().unwrap().clone().unwrap();
        assert_eq!(r.bytes_sent, 100);
        assert!(r.completed, "fully-sent body must be completed");
        assert!(!r.early_abort, "fully-sent body must not be an abort");
        assert_eq!(r.error_kind, None);
    }

    #[tokio::test]
    async fn counts_bytes_across_frames() {
        // Drive frame-by-frame and stop after the first frame to simulate a
        // partial read.
        let counter = Arc::new(AtomicU64::new(0));
        let c = counter.clone();
        let cb: CompleteFn = Arc::new(move |r: AssetDownloadResult| {
            c.store(r.bytes_sent, Ordering::SeqCst);
        });
        let inner: Full<Bytes> = Full::new(Bytes::from(vec![1u8; 10]));
        let mut body = TrackedBody::new(inner, Some(1000), HttpProtocol::H1, cb);
        // Pull exactly one frame, then drop.
        let frame = std::pin::Pin::new(&mut body)
            .frame()
            .await
            .unwrap()
            .unwrap();
        assert!(frame.is_data());
        drop(body);
        assert_eq!(counter.load(Ordering::SeqCst), 10);
    }
}
