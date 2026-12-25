//! Storage layer: a `BotSignalStore` trait, a dev in-memory implementation,
//! and session-level aggregation into `AssetCompletionStats`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::event::AssetDownloadEvent;

/// Aggregated asset behaviour for one session. Drives the bot score.
///
/// The trailing fields serve individual scoring rules (api access, stream
/// resets, headers-only reads) and are documented inline.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetCompletionStats {
    pub session_id: String,
    pub requested_assets: u32,
    pub completed_assets: u32,
    pub aborted_assets: u32,
    pub image_requested: u32,
    pub image_completed: u32,
    pub image_aborted: u32,
    pub js_requested: u32,
    pub js_completed: u32,
    pub css_requested: u32,
    pub css_completed: u32,
    pub total_bytes_expected: u64,
    pub total_bytes_sent: u64,
    pub asset_completion_rate: f32,
    pub image_completion_rate: f32,

    // --- fields for individual scoring rules ---
    /// Non-asset (document / JSON / API) requests in the session. Needed for
    /// the `DirectApiAccessWithoutAssets` rule.
    pub requested_api: u32,
    /// Assets whose body terminated via HTTP/2 RST_STREAM.
    pub h2_stream_resets: u32,
    /// Assets whose body terminated via HTTP/3 RESET_STREAM / STOP_SENDING.
    pub h3_stream_resets: u32,
    /// Assets where the client took only headers / a trivial body prefix.
    pub headers_only_assets: u32,
    /// Byte-level completion: `total_bytes_sent / total_bytes_expected`.
    pub byte_completion_rate: f32,
}

impl AssetCompletionStats {
    /// Fold a session's events into aggregate stats.
    pub fn from_events(session_id: &str, events: &[AssetDownloadEvent], requested_api: u32) -> Self {
        let mut s = AssetCompletionStats {
            session_id: session_id.to_owned(),
            requested_api,
            ..Default::default()
        };

        for e in events {
            s.requested_assets += 1;
            s.total_bytes_sent += e.bytes_sent;
            // Use declared length when known, else fall back to the bytes sent
            // so the byte rate stays well-defined.
            s.total_bytes_expected += e.content_length.unwrap_or(e.bytes_sent);

            if e.completed {
                s.completed_assets += 1;
            } else if e.early_abort {
                s.aborted_assets += 1;
            }

            if e.asset_type.is_image() {
                s.image_requested += 1;
                if e.completed {
                    s.image_completed += 1;
                } else if e.early_abort {
                    s.image_aborted += 1;
                }
            } else if e.asset_type.is_js() {
                s.js_requested += 1;
                if e.completed {
                    s.js_completed += 1;
                }
            } else if e.asset_type.is_css() {
                s.css_requested += 1;
                if e.completed {
                    s.css_completed += 1;
                }
            }

            if e.is_h2_stream_reset() {
                s.h2_stream_resets += 1;
            }
            if e.is_h3_stream_reset() {
                s.h3_stream_resets += 1;
            }
            if e.is_headers_only() {
                s.headers_only_assets += 1;
            }
        }

        s.asset_completion_rate = ratio(s.completed_assets, s.requested_assets);
        s.image_completion_rate = ratio(s.image_completed, s.image_requested);
        s.byte_completion_rate = ratio_u64(s.total_bytes_sent, s.total_bytes_expected);
        s
    }
}

fn ratio(num: u32, denom: u32) -> f32 {
    if denom == 0 {
        0.0
    } else {
        num as f32 / denom as f32
    }
}

fn ratio_u64(num: u64, denom: u64) -> f32 {
    if denom == 0 {
        0.0
    } else {
        (num as f64 / denom as f64) as f32
    }
}

/// Persistence contract for the bot-detection signal.
///
/// `record_asset_event_sync` is the hot path called from the streaming body's
/// completion callback — it must not block on async I/O. The async methods are
/// the query/contract surface used by the API. A shared backend (Redis,
/// Postgres, ClickHouse, an async queue) implements all three; the in-memory
/// dev store routes the async writer through the sync one.
#[async_trait]
pub trait BotSignalStore: Send + Sync + 'static {
    /// Synchronous, non-blocking ingest for the body callback.
    fn record_asset_event_sync(&self, event: AssetDownloadEvent);

    /// Count a non-asset (document / API) request for the session.
    fn record_api_request_sync(&self, session_id: &str);

    async fn record_asset_event(&self, event: AssetDownloadEvent) {
        self.record_asset_event_sync(event);
    }

    async fn get_asset_stats(&self, session_id: &str) -> AssetCompletionStats;
}

/// In-memory store for development and tests. Keeps raw events per session and
/// aggregates on read.
///
/// Memory is **bounded** so the detector can never become its own
/// memory-exhaustion DoS vector under a client that rotates session ids/UAs or a
/// single session that pulls a huge number of assets:
///   * at most [`MAX_EVENTS_PER_SESSION`] events per session (oldest dropped),
///   * sessions idle longer than [`SESSION_TTL_SECS`] are swept,
///   * at most [`MAX_SESSIONS`] live sessions (least-recently-seen evicted).
/// A shared backend (Redis/Postgres/ClickHouse) would aggregate on write
/// instead of retaining raw events; this dev store keeps the events but caps
/// them.
#[derive(Default)]
pub struct InMemoryStore {
    inner: Mutex<HashMap<String, SessionData>>,
    /// Epoch seconds of the last sweep.
    swept: AtomicI64,
}

/// Max raw events retained per session. Aggregate rules (rates, abort counts)
/// stay representative well under this; the cap only sheds runaway sessions.
const MAX_EVENTS_PER_SESSION: usize = 512;
/// Idle sessions older than this (seconds) are evicted on the next sweep.
const SESSION_TTL_SECS: i64 = 1800; // 30 min
/// How often a write also sweeps expired sessions.
const SWEEP_SECS: i64 = 60;
/// Hard ceiling on tracked sessions; the least-recently-seen is dropped first.
const MAX_SESSIONS: usize = 50_000;

#[derive(Default)]
struct SessionData {
    events: Vec<AssetDownloadEvent>,
    api_requests: u32,
    /// Epoch seconds of the most recent write — drives TTL and LRU eviction.
    last_seen: i64,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this write is the one that sweeps.
    fn sweep_due(&self, now: i64) -> bool {
        let due = now - self.swept.load(Ordering::Relaxed) >= SWEEP_SECS;
        if due {
            self.swept.store(now, Ordering::Relaxed);
        }
        due
    }

    /// Evict expired and, if still over capacity, least-recently-seen sessions.
    /// Called under the held lock right after a fresh write touched `now`.
    fn evict(map: &mut HashMap<String, SessionData>, now: i64) {
        map.retain(|_, d| now.saturating_sub(d.last_seen) <= SESSION_TTL_SECS);
        if map.len() <= MAX_SESSIONS {
            return;
        }
        // Over the hard cap even after TTL sweep: drop the oldest entries until
        // back under the ceiling. O(n) but only runs while saturated.
        let mut by_age: Vec<(i64, String)> =
            map.iter().map(|(k, d)| (d.last_seen, k.clone())).collect();
        by_age.sort_unstable_by_key(|(ts, _)| *ts);
        let overflow = map.len() - MAX_SESSIONS;
        for (_, k) in by_age.into_iter().take(overflow) {
            map.remove(&k);
        }
    }
}

#[async_trait]
impl BotSignalStore for InMemoryStore {
    fn record_asset_event_sync(&self, event: AssetDownloadEvent) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut map = self.inner.lock().unwrap();
        let over_cap = {
            let data = map.entry(event.session_id.clone()).or_default();
            data.last_seen = now;
            data.events.push(event);
            // Bound per-session retention: drop the oldest events past the cap.
            if data.events.len() > MAX_EVENTS_PER_SESSION {
                let drop_n = data.events.len() - MAX_EVENTS_PER_SESSION;
                data.events.drain(0..drop_n);
            }
            map.len() > MAX_SESSIONS
        };
        if over_cap || self.sweep_due(now) {
            Self::evict(&mut map, now);
        }
    }

    fn record_api_request_sync(&self, session_id: &str) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut map = self.inner.lock().unwrap();
        let over_cap = {
            let data = map.entry(session_id.to_owned()).or_default();
            data.last_seen = now;
            data.api_requests = data.api_requests.saturating_add(1);
            map.len() > MAX_SESSIONS
        };
        if over_cap || self.sweep_due(now) {
            Self::evict(&mut map, now);
        }
    }

    async fn get_asset_stats(&self, session_id: &str) -> AssetCompletionStats {
        let map = self.inner.lock().unwrap();
        match map.get(session_id) {
            Some(data) => {
                AssetCompletionStats::from_events(session_id, &data.events, data.api_requests)
            }
            None => AssetCompletionStats {
                session_id: session_id.to_owned(),
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{AssetType, HttpProtocol};
    use crate::event::{AssetDownloadEvent, AssetDownloadResult, AssetRequestMeta};

    fn meta(path: &str, asset_type: AssetType) -> AssetRequestMeta {
        AssetRequestMeta {
            request_id: "r".into(),
            session_id: "sess".into(),
            ip: "1.2.3.4".into(),
            user_agent: None,
            path: path.into(),
            asset_type,
            protocol: HttpProtocol::H2,
            status: 200,
        }
    }

    fn event(path: &str, t: AssetType, sent: u64, len: u64, err: Option<&str>) -> AssetDownloadEvent {
        let r = AssetDownloadResult::compute(sent, Some(len), err.map(|s| s.to_owned()));
        AssetDownloadEvent::from_result(&meta(path, t), r, 5)
    }

    #[tokio::test]
    async fn aggregates_session() {
        let store = InMemoryStore::new();
        store
            .record_asset_event(event("/a.jpg", AssetType::Jpg, 100, 100, None))
            .await;
        store
            .record_asset_event(event("/b.jpg", AssetType::Jpg, 10, 1000, None))
            .await;
        store
            .record_asset_event(event("/app.js", AssetType::Js, 500, 500, None))
            .await;
        let s = store.get_asset_stats("sess").await;
        assert_eq!(s.requested_assets, 3);
        assert_eq!(s.completed_assets, 2);
        assert_eq!(s.aborted_assets, 1);
        assert_eq!(s.image_requested, 2);
        assert_eq!(s.image_completed, 1);
        assert_eq!(s.image_aborted, 1);
        assert!((s.image_completion_rate - 0.5).abs() < 1e-6);
    }

    #[tokio::test]
    async fn an_expired_session_goes_with_a_later_write() {
        let store = InMemoryStore::new();
        store.record_api_request_sync("old");
        store.inner.lock().unwrap().get_mut("old").unwrap().last_seen -= SESSION_TTL_SECS + 1;
        store.record_api_request_sync("new");
        assert_eq!(store.inner.lock().unwrap().len(), 2);
        store.swept.store(0, Ordering::Relaxed);
        store.record_api_request_sync("new");
        assert_eq!(store.inner.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn per_session_events_are_capped() {
        let store = InMemoryStore::new();
        // Push well past the cap; the store must retain at most the cap.
        for _ in 0..(MAX_EVENTS_PER_SESSION + 200) {
            store
                .record_asset_event(event("/a.jpg", AssetType::Jpg, 100, 100, None))
                .await;
        }
        let map = store.inner.lock().unwrap();
        let n = map.get("sess").unwrap().events.len();
        assert_eq!(n, MAX_EVENTS_PER_SESSION);
    }
}
