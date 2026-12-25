//! Server-side asset-completion bot-detection signal.
//!
//! Tracks whether clients actually read static assets (especially images) to
//! the end, and turns that into a contribution to the cumulative Bot Score.
//!
//! ## Module map
//! * [`asset`] — path/extension classification + negotiated protocol.
//! * [`event`] — per-request event + body-completion result.
//! * [`body`] — [`body::TrackedBody`], the byte-counting `http_body::Body` wrapper.
//! * [`protocol`] — h1/h2/h3 error classification + the H3 integration trait.
//! * [`store`] — [`store::BotSignalStore`] + in-memory dev store + aggregation.
//! * [`session`] — cookie-first session id with a fallback key.
//! * [`score`] — reason codes + scoring rules (weak-signal, never blocks alone).
//! * [`metrics`] — atomic counters behind `GET /metrics`.
//! * [`middleware`] — axum/tower middleware wiring it together.
//! * [`api`] — `GET /bot-score`, `GET /metrics`.
//!
//! See `src/main.rs` for an end-to-end wiring example.

pub mod api;
pub mod asset;
pub mod body;
pub mod event;
pub mod metrics;
pub mod middleware;
pub mod protocol;
pub mod score;
pub mod session;
pub mod store;

// Convenient re-exports.
pub use asset::{AssetType, HttpProtocol};
pub use body::TrackedBody;
pub use event::{AssetDownloadEvent, AssetDownloadResult, AssetRequestMeta};
pub use metrics::Metrics;
pub use middleware::{track_assets, TrackingContext};
pub use protocol::{classify_body_error, ErrorClass, H3StreamObserver, ProtocolErrorClassifier};
pub use score::{score_asset_signal, Action, ReasonCode, ScoredSignal};
pub use session::{SessionResolver, TlsFingerprint};
pub use store::{AssetCompletionStats, BotSignalStore, InMemoryStore};
