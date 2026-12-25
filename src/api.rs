//! HTTP API: `GET /bot-score` and `GET /metrics`.

use axum::{
    extract::State,
    response::{IntoResponse, Json},
};
use http::Request;
use serde::Serialize;

use crate::middleware::TrackingContext;
use crate::score::{score_asset_signal, Action, ReasonCode};
use crate::store::AssetCompletionStats;

/// Subset of stats surfaced in the API response.
#[derive(Debug, Serialize)]
pub struct AssetStatsView {
    pub requested_assets: u32,
    pub completed_assets: u32,
    pub aborted_assets: u32,
    pub asset_completion_rate: f32,
    pub image_completion_rate: f32,
}

impl From<&AssetCompletionStats> for AssetStatsView {
    fn from(s: &AssetCompletionStats) -> Self {
        AssetStatsView {
            requested_assets: s.requested_assets,
            completed_assets: s.completed_assets,
            aborted_assets: s.aborted_assets,
            asset_completion_rate: s.asset_completion_rate,
            image_completion_rate: s.image_completion_rate,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BotScoreResponse {
    pub score: u32,
    pub action: Action,
    pub reasons: Vec<String>,
    pub asset_stats: AssetStatsView,
}

/// Build the score response for a session. Pure function so it can be reused /
/// unit-tested and combined with other detectors' scores.
pub fn build_response(stats: &AssetCompletionStats) -> BotScoreResponse {
    let signal = score_asset_signal(stats);
    BotScoreResponse {
        score: signal.score,
        action: signal.action(),
        reasons: signal
            .reasons
            .iter()
            .map(ReasonCode::as_str)
            .map(str::to_owned)
            .collect(),
        asset_stats: AssetStatsView::from(stats),
    }
}

/// `GET /bot-score` — score the *calling* session (resolved from its cookie /
/// fallback key). Note: this signal is one input to the cumulative Bot Score;
/// `action` here reflects this signal alone.
pub async fn bot_score(
    State(ctx): State<TrackingContext>,
    req: Request<axum::body::Body>,
) -> impl IntoResponse {
    let session = ctx.session.resolve(&req);
    let stats = ctx.store.get_asset_stats(&session.id).await;
    Json(build_response(&stats))
}

/// `GET /metrics` — JSON metrics snapshot (swap for the Prometheus exposition
/// format to scrape it).
pub async fn metrics(State(ctx): State<TrackingContext>) -> impl IntoResponse {
    Json(ctx.metrics.snapshot())
}
