//! Per-request asset events and the body-completion result.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::asset::{AssetType, HttpProtocol};

/// Outcome of streaming one response body, produced by `TrackedBody`'s
/// completion callback. Framework-agnostic.
#[derive(Debug, Clone, PartialEq)]
pub struct AssetDownloadResult {
    pub bytes_sent: u64,
    pub content_length: Option<u64>,
    pub completed: bool,
    pub early_abort: bool,
    /// Normalised reason string when the stream did not finish cleanly.
    pub error_kind: Option<String>,
}

impl AssetDownloadResult {
    /// Derive completed / early_abort from the bytes sent.
    ///
    /// Rules:
    /// * known length: completed iff `bytes_sent >= content_length` and no error;
    /// * unknown length (chunked): completed iff the stream ended without error;
    /// * early_abort is the complement — any error, or a known length not
    ///   reached.
    pub fn compute(bytes_sent: u64, content_length: Option<u64>, error_kind: Option<String>) -> Self {
        let completed = error_kind.is_none()
            && content_length.is_none_or(|len| bytes_sent >= len);
        AssetDownloadResult {
            bytes_sent,
            content_length,
            completed,
            early_abort: !completed,
            error_kind,
        }
    }

    /// `bytes_sent / content_length`, clamped to `[0, 1]`. When the length is
    /// unknown: `1.0` for a clean finish and `0.0` for an abort.
    pub fn completion_ratio(&self) -> f32 {
        match self.content_length {
            Some(0) => 1.0,
            Some(len) => (self.bytes_sent as f32 / len as f32).clamp(0.0, 1.0),
            None => {
                if self.completed {
                    1.0
                } else {
                    0.0
                }
            }
        }
    }
}

/// Immutable per-request context captured *before* the body starts streaming,
/// so the completion callback can build a full event without holding the
/// request.
#[derive(Debug, Clone)]
pub struct AssetRequestMeta {
    pub request_id: String,
    pub session_id: String,
    pub ip: String,
    pub user_agent: Option<String>,
    pub path: String,
    pub asset_type: AssetType,
    pub protocol: HttpProtocol,
    pub status: u16,
}

/// A fully-resolved asset download event, ready for the store / structured log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetDownloadEvent {
    pub request_id: String,
    pub session_id: String,
    pub ip: String,
    pub user_agent: Option<String>,
    pub path: String,
    pub asset_type: AssetType,
    pub protocol: HttpProtocol,
    pub status: u16,
    pub content_length: Option<u64>,
    pub bytes_sent: u64,
    pub completed: bool,
    pub completion_ratio: f32,
    pub early_abort: bool,
    pub duration_ms: u64,
    pub error_kind: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub timestamp: OffsetDateTime,
}

impl AssetDownloadEvent {
    pub fn from_result(meta: &AssetRequestMeta, result: AssetDownloadResult, duration_ms: u64) -> Self {
        AssetDownloadEvent {
            request_id: meta.request_id.clone(),
            session_id: meta.session_id.clone(),
            ip: meta.ip.clone(),
            user_agent: meta.user_agent.clone(),
            path: meta.path.clone(),
            asset_type: meta.asset_type,
            protocol: meta.protocol,
            status: meta.status,
            content_length: result.content_length,
            bytes_sent: result.bytes_sent,
            completed: result.completed,
            completion_ratio: result.completion_ratio(),
            early_abort: result.early_abort,
            duration_ms,
            error_kind: result.error_kind,
            timestamp: OffsetDateTime::now_utc(),
        }
    }

    /// True when the client took only headers / a trivial prefix of the body
    /// despite a non-trivial declared length. Feeds the "only headers read"
    /// scoring rule.
    pub fn is_headers_only(&self) -> bool {
        const MIN_MEANINGFUL_LEN: u64 = 1024; // ignore tiny assets
        match self.content_length {
            Some(len) if len >= MIN_MEANINGFUL_LEN => {
                self.completion_ratio < 0.05 || self.bytes_sent == 0
            }
            _ => false,
        }
    }

    pub fn is_h2_stream_reset(&self) -> bool {
        self.error_kind.as_deref() == Some("h2_stream_reset_on_asset")
    }

    pub fn is_h3_stream_reset(&self) -> bool {
        self.error_kind.as_deref() == Some("h3_stream_reset_on_asset")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_length_complete() {
        let r = AssetDownloadResult::compute(100, Some(100), None);
        assert!(r.completed && !r.early_abort);
        assert_eq!(r.completion_ratio(), 1.0);
    }

    #[test]
    fn known_length_short_is_abort() {
        let r = AssetDownloadResult::compute(40, Some(100), None);
        assert!(!r.completed && r.early_abort);
        assert!((r.completion_ratio() - 0.4).abs() < 1e-6);
    }

    #[test]
    fn unknown_length_clean_end_completes() {
        let r = AssetDownloadResult::compute(2048, None, None);
        assert!(r.completed && !r.early_abort);
    }

    #[test]
    fn error_forces_abort() {
        let r = AssetDownloadResult::compute(2048, None, Some("broken_pipe".into()));
        assert!(!r.completed && r.early_abort);
    }
}
