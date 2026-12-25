//! Bot-score integration.
//!
//! This module turns `AssetCompletionStats` into a *contribution* to the
//! cumulative Bot Score. It deliberately does not block or make a final
//! allow/deny decision on its own — asset-completion is a **weak signal** (one
//! unfinished image means nothing). Callers should add `ScoredSignal::score`
//! to scores from other detectors before choosing an action.

use serde::{Deserialize, Serialize};

use crate::store::AssetCompletionStats;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    StaticAssetsNotRequested,
    LowAssetCompletionRate,
    LowImageCompletionRate,
    ImageEarlyAbort,
    MultipleAssetAborts,
    DirectApiAccessWithoutAssets,
    H2StreamResetOnAsset,
    H3StreamResetOnAsset,
    /// Asset requested but only headers / a trivial prefix were read.
    AssetHeadersOnly,
}

impl ReasonCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReasonCode::StaticAssetsNotRequested => "static_assets_not_requested",
            ReasonCode::LowAssetCompletionRate => "low_asset_completion_rate",
            ReasonCode::LowImageCompletionRate => "low_image_completion_rate",
            ReasonCode::ImageEarlyAbort => "image_early_abort",
            ReasonCode::MultipleAssetAborts => "multiple_asset_aborts",
            ReasonCode::DirectApiAccessWithoutAssets => "direct_api_access_without_assets",
            ReasonCode::H2StreamResetOnAsset => "h2_stream_reset_on_asset",
            ReasonCode::H3StreamResetOnAsset => "h3_stream_reset_on_asset",
            ReasonCode::AssetHeadersOnly => "asset_headers_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Observe,
    Challenge,
    Block,
}

impl Action {
    /// Map a *cumulative* score to an action. Thresholds are intentionally
    /// conservative for this signal — most outcomes are `observe`.
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=19 => Action::Allow,
            20..=49 => Action::Observe,
            50..=79 => Action::Challenge,
            _ => Action::Block,
        }
    }
}

/// The asset-completion signal's contribution to the Bot Score.
#[derive(Debug, Clone)]
pub struct ScoredSignal {
    pub score: u32,
    pub reasons: Vec<ReasonCode>,
}

impl ScoredSignal {
    /// Action derived from this signal *alone* — convenient for the demo
    /// endpoint. A real decision adds `score` to other detectors first.
    pub fn action(&self) -> Action {
        Action::from_score(self.score)
    }
}

/// Score the asset-completion signal for one session.
///
/// Reason codes are emitted alongside the points so the decision is
/// explainable.
pub fn score_asset_signal(stats: &AssetCompletionStats) -> ScoredSignal {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();

    // No assets at all, but the client hit the API: classic headless/scraper.
    if stats.requested_assets == 0 {
        if stats.requested_api > 0 {
            score += 15;
            reasons.push(ReasonCode::StaticAssetsNotRequested);
            reasons.push(ReasonCode::DirectApiAccessWithoutAssets);
        }
        // Nothing else to score without asset events.
        return ScoredSignal { score, reasons };
    }

    // Images requested but mostly not finished.
    if stats.image_requested > 0 && stats.image_completion_rate < 0.5 {
        score += 10;
        reasons.push(ReasonCode::LowImageCompletionRate);
    }

    // Overall completion rate poor.
    if stats.asset_completion_rate < 0.6 {
        score += 10;
        reasons.push(ReasonCode::LowAssetCompletionRate);
    }

    // Many aborts in a single session.
    if stats.aborted_assets >= 3 {
        score += 15;
        reasons.push(ReasonCode::MultipleAssetAborts);
    }

    // Repeated image aborts specifically.
    if stats.image_aborted >= 2 {
        score += 10;
        reasons.push(ReasonCode::ImageEarlyAbort);
    }

    // Assets where only headers / a trivial prefix were read.
    if stats.headers_only_assets > 0 {
        score += 10;
        reasons.push(ReasonCode::AssetHeadersOnly);
    }

    // Stream-level resets on assets (protocol-specific).
    if stats.h2_stream_resets > 0 {
        score += 10;
        reasons.push(ReasonCode::H2StreamResetOnAsset);
    }
    if stats.h3_stream_resets > 0 {
        score += 10;
        reasons.push(ReasonCode::H3StreamResetOnAsset);
    }

    // Cap this signal's contribution so it can never dominate the cumulative
    // score on its own (weak-signal discipline).
    score = score.min(50);

    ScoredSignal { score, reasons }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats() -> AssetCompletionStats {
        AssetCompletionStats {
            session_id: "s".into(),
            ..Default::default()
        }
    }

    #[test]
    fn direct_api_access() {
        let mut s = stats();
        s.requested_api = 4;
        let scored = score_asset_signal(&s);
        assert_eq!(scored.score, 15);
        assert!(scored.reasons.contains(&ReasonCode::DirectApiAccessWithoutAssets));
    }

    #[test]
    fn low_image_completion() {
        let mut s = stats();
        s.requested_assets = 8;
        s.completed_assets = 3;
        s.asset_completion_rate = 3.0 / 8.0;
        s.image_requested = 4;
        s.image_completed = 1;
        s.image_completion_rate = 0.25;
        let scored = score_asset_signal(&s);
        assert!(scored.reasons.contains(&ReasonCode::LowImageCompletionRate));
        assert!(scored.reasons.contains(&ReasonCode::LowAssetCompletionRate));
        assert!(scored.score >= 20);
    }

    #[test]
    fn healthy_session_scores_zero() {
        let mut s = stats();
        s.requested_assets = 10;
        s.completed_assets = 10;
        s.asset_completion_rate = 1.0;
        s.image_requested = 5;
        s.image_completed = 5;
        s.image_completion_rate = 1.0;
        let scored = score_asset_signal(&s);
        assert_eq!(scored.score, 0);
        assert!(scored.reasons.is_empty());
    }
}
