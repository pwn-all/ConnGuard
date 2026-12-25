//! Protocol-aware classification of body-stream errors.
//!
//! When the server fails to finish writing a response body, the *reason* says a
//! lot about intent. A browser that aborts a half-loaded image trips a broken
//! pipe / RST_STREAM; a scraper that only reads headers closes the stream
//! early. The underlying transport error is normalised into a small set of
//! classes and rendered as a protocol-specific reason string.

use crate::asset::HttpProtocol;

/// Normalised class of a terminal body-stream error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorClass {
    /// TCP/HTTP1: peer closed the read side while the server was still writing.
    BrokenPipe,
    /// TCP: connection reset by peer.
    ConnectionReset,
    /// HTTP/2 RST_STREAM or HTTP/3 RESET_STREAM — peer reset a single stream.
    StreamReset,
    /// HTTP/3 STOP_SENDING — peer asked to stop producing the body.
    StopSending,
    /// Generic write failure (timeout, encoder error, ...).
    WriteError,
    /// Anything unmapped; carries the original message for the log.
    Other(String),
}

impl ErrorClass {
    /// Render a stable, protocol-aware reason string for logs / reason codes.
    pub fn reason(&self, protocol: HttpProtocol) -> String {
        match self {
            ErrorClass::BrokenPipe => "broken_pipe".to_owned(),
            ErrorClass::ConnectionReset => "connection_reset".to_owned(),
            ErrorClass::WriteError => "write_error".to_owned(),
            ErrorClass::StreamReset | ErrorClass::StopSending => match protocol {
                HttpProtocol::H3 => "h3_stream_reset_on_asset".to_owned(),
                // h2 (and h1, which has no real streams) fall back to the h2 label.
                _ => "h2_stream_reset_on_asset".to_owned(),
            },
            ErrorClass::Other(msg) => format!("error:{msg}"),
        }
    }

    pub fn is_stream_reset(&self) -> bool {
        matches!(self, ErrorClass::StreamReset | ErrorClass::StopSending)
    }
}

/// Best-effort classification of a body error.
///
/// Walks the `source()` chain looking for a concrete `std::io::Error` (covers
/// HTTP/1.1 broken pipe / connection reset) and otherwise falls back to
/// string-matching the error's `Display` for protocol reset markers. For
/// precision, plug in a [`ProtocolErrorClassifier`] that downcasts to
/// `h2::Error` / your h3 stack's error type directly — string matching is the
/// portable default.
pub fn classify_body_error<E>(err: &E) -> ErrorClass
where
    E: std::error::Error + 'static,
{
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return from_io_kind(io.kind());
        }
        let s = e.to_string().to_ascii_lowercase();
        if s.contains("stop_sending") {
            return ErrorClass::StopSending;
        }
        if s.contains("rst_stream")
            || s.contains("rststream")
            || s.contains("reset_stream")
            || s.contains("stream reset")
            || s.contains("stream was reset")
            || s.contains("refused_stream")
            || s.contains("request_cancelled")
            || s.contains("h3_request_cancelled")
        {
            return ErrorClass::StreamReset;
        }
        if s.contains("broken pipe") {
            return ErrorClass::BrokenPipe;
        }
        if s.contains("connection reset") {
            return ErrorClass::ConnectionReset;
        }
        current = e.source();
    }
    ErrorClass::Other(err.to_string())
}

fn from_io_kind(kind: std::io::ErrorKind) -> ErrorClass {
    use std::io::ErrorKind::*;
    match kind {
        BrokenPipe => ErrorClass::BrokenPipe,
        ConnectionReset => ErrorClass::ConnectionReset,
        ConnectionAborted | NotConnected => ErrorClass::ConnectionReset,
        _ => ErrorClass::WriteError,
    }
}

/// Pluggable, precise classifier hook. Implement this in your server crate to
/// downcast to the concrete transport error types (`h2::Error::reason()`, etc.)
/// instead of relying on string matching.
pub trait ProtocolErrorClassifier: Send + Sync {
    fn classify(&self, err: &(dyn std::error::Error + 'static)) -> Option<ErrorClass>;
}

/// Integration point for an HTTP/3 / QUIC stack.
///
/// H3 stream resets do not surface as body-write errors the way h2 RST_STREAM
/// does — they arrive as `STOP_SENDING` / `RESET_STREAM` frames on the QUIC
/// connection. When you wire a real h3 layer (quinn + h3), implement this trait
/// and call it from your stream handler so resets feed the same pipeline.
///
/// If H3 is not connected yet, this trait is the seam to fill in later; nothing
/// else in the module needs to change.
pub trait H3StreamObserver: Send + Sync {
    /// Peer sent STOP_SENDING for the stream serving `path`.
    fn on_stop_sending(&self, session_id: &str, path: &str, error_code: u64);
    /// Peer sent RESET_STREAM for the stream serving `path`.
    fn on_reset_stream(&self, session_id: &str, path: &str, error_code: u64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt;

    #[derive(Debug)]
    struct StrErr(&'static str);
    impl fmt::Display for StrErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for StrErr {}

    #[test]
    fn io_broken_pipe() {
        let e = std::io::Error::from(std::io::ErrorKind::BrokenPipe);
        assert_eq!(classify_body_error(&e), ErrorClass::BrokenPipe);
    }

    #[test]
    fn h2_reset_from_message() {
        let e = StrErr("stream error: stream reset: RST_STREAM");
        let class = classify_body_error(&e);
        assert!(class.is_stream_reset());
        assert_eq!(class.reason(HttpProtocol::H2), "h2_stream_reset_on_asset");
    }

    #[test]
    fn h3_reset_label() {
        let e = StrErr("RESET_STREAM received");
        let class = classify_body_error(&e);
        assert_eq!(class.reason(HttpProtocol::H3), "h3_stream_reset_on_asset");
    }
}
