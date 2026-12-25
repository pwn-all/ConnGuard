//! Lightweight metrics counters.
//!
//! Kept dependency-free (plain atomics) so the crate builds anywhere. The
//! `snapshot()` fields are the metric names; wire it to Prometheus by exposing
//! these as counters/gauges in your `/metrics` handler (e.g. via the
//! `metrics`/`prometheus` crate) — see `Metrics::record`.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::event::AssetDownloadEvent;

#[derive(Default)]
pub struct Metrics {
    asset_requests_total: AtomicU64,
    asset_completed_total: AtomicU64,
    asset_aborted_total: AtomicU64,
    image_requests_total: AtomicU64,
    image_completed_total: AtomicU64,
    h2_asset_stream_resets_total: AtomicU64,
    h3_asset_stream_resets_total: AtomicU64,
    bytes_sent_total: AtomicU64,
    bytes_expected_total: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Update counters from a completed asset event. Called on the body
    /// callback path. To export to Prometheus, mirror each `fetch_add` into a
    /// real counter here (or scrape `snapshot()`).
    pub fn record(&self, e: &AssetDownloadEvent) {
        self.asset_requests_total.fetch_add(1, Ordering::Relaxed);
        if e.completed {
            self.asset_completed_total.fetch_add(1, Ordering::Relaxed);
        }
        if e.early_abort {
            self.asset_aborted_total.fetch_add(1, Ordering::Relaxed);
        }
        if e.asset_type.is_image() {
            self.image_requests_total.fetch_add(1, Ordering::Relaxed);
            if e.completed {
                self.image_completed_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        if e.is_h2_stream_reset() {
            self.h2_asset_stream_resets_total.fetch_add(1, Ordering::Relaxed);
        }
        if e.is_h3_stream_reset() {
            self.h3_asset_stream_resets_total.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes_sent_total.fetch_add(e.bytes_sent, Ordering::Relaxed);
        self.bytes_expected_total
            .fetch_add(e.content_length.unwrap_or(e.bytes_sent), Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let requests = self.asset_requests_total.load(Ordering::Relaxed);
        let completed = self.asset_completed_total.load(Ordering::Relaxed);
        let img_req = self.image_requests_total.load(Ordering::Relaxed);
        let img_done = self.image_completed_total.load(Ordering::Relaxed);
        MetricsSnapshot {
            asset_requests_total: requests,
            asset_completed_total: completed,
            asset_aborted_total: self.asset_aborted_total.load(Ordering::Relaxed),
            asset_completion_rate: rate(completed, requests),
            image_completion_rate: rate(img_done, img_req),
            h2_asset_stream_resets_total: self.h2_asset_stream_resets_total.load(Ordering::Relaxed),
            h3_asset_stream_resets_total: self.h3_asset_stream_resets_total.load(Ordering::Relaxed),
        }
    }
}

fn rate(num: u64, denom: u64) -> f32 {
    if denom == 0 {
        0.0
    } else {
        (num as f64 / denom as f64) as f32
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MetricsSnapshot {
    pub asset_requests_total: u64,
    pub asset_completed_total: u64,
    pub asset_aborted_total: u64,
    pub asset_completion_rate: f32,
    pub image_completion_rate: f32,
    pub h2_asset_stream_resets_total: u64,
    pub h3_asset_stream_resets_total: u64,
}
