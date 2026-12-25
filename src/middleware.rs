//! Tower/axum middleware that wraps static-file responses in `TrackedBody` and
//! records an `AssetDownloadEvent` when each body finishes streaming.
//!
//! ## Adapting to another framework
//!
//! The only framework-specific parts are:
//!   * pulling the request metadata (path, version, headers, peer addr);
//!   * splitting the response into parts + body and re-wrapping the body.
//!
//! Everything the callback does (`TrackedBody`, `Metrics`, `BotSignalStore`) is
//! framework-agnostic. For actix/warp/hyper-direct, replicate `track_assets`
//! against that framework's request/response types.

use std::sync::Arc;
use std::time::Instant;

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use http_body::Body as _; // for size_hint()

use crate::asset::{AssetType, HttpProtocol};
use crate::body::{CompleteFn, TrackedBody};
use crate::event::{AssetDownloadEvent, AssetRequestMeta};
use crate::metrics::Metrics;
use crate::session::{client_ip, SessionResolver};
use crate::store::BotSignalStore;

/// Shared state for the tracking middleware and the API handlers.
#[derive(Clone)]
pub struct TrackingContext {
    pub store: Arc<dyn BotSignalStore>,
    pub metrics: Arc<Metrics>,
    pub session: SessionResolver,
}

impl TrackingContext {
    pub fn new(store: Arc<dyn BotSignalStore>) -> Self {
        TrackingContext {
            store,
            metrics: Arc::new(Metrics::new()),
            session: SessionResolver::default(),
        }
    }
}

/// Of a path or User-Agent.
const MAX_KEPT_CHARS: usize = 512;

/// Introspection endpoints, never counted as "API access".
fn is_introspection(path: &str) -> bool {
    matches!(path, "/bot-score" | "/metrics" | "/health" | "/healthz")
}

/// axum middleware: `axum::middleware::from_fn_with_state(ctx, track_assets)`.
pub async fn track_assets(
    State(ctx): State<TrackingContext>,
    req: Request,
    next: Next,
) -> Response {
    // Kept with each event, so cut: hyper takes headers of up to 400 KB.
    let cut = |text: &str| text.chars().take(MAX_KEPT_CHARS).collect::<String>();
    let path = cut(req.uri().path());
    let method = req.method().clone();
    let asset_type = AssetType::from_path(req.uri().path());
    let protocol = HttpProtocol::from_version(req.version());
    let session = ctx.session.resolve(&req);
    let ip = client_ip(&req).unwrap_or_else(|| "unknown".to_owned());
    let user_agent = req
        .headers()
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(cut);
    let request_id = uuid::Uuid::new_v4().to_string();
    let start = Instant::now();

    let mut resp = next.run(req).await;

    // Non-asset request: count it as API/document access (used by the
    // DirectApiAccessWithoutAssets rule) and pass the response through.
    let Some(asset_type) = asset_type else {
        if !is_introspection(&path) {
            ctx.store.record_api_request_sync(&session.id);
        }
        // Establish a stable first-party session cookie for cookie-less clients,
        // so subsequent requests resolve to a high-confidence cookie session
        // instead of the time-bucketed fallback that collapses NAT clients.
        if !session.from_cookie {
            set_session_cookie(&mut resp, &ctx.session.cookie_name);
        }
        return resp;
    };

    let status = resp.status().as_u16();

    // Responses that carry no body by definition: a `HEAD` request, a `304 Not
    // Modified` cache revalidation, `204 No Content`, or any `1xx`. These have
    // `bytes_sent == 0` legitimately, so wrapping them would mislabel an ordinary
    // (and pro-human) conditional request as an "early abort". A 304 in
    // particular is strong evidence of a real, cache-warmed browser — never
    // score it as an abort. Pass straight through without tracking.
    let bodyless = method == http::Method::HEAD
        || status == 304
        || status == 204
        || (100..200).contains(&status);
    if bodyless {
        return resp;
    }

    let header_len = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let (parts, body) = resp.into_parts();
    // Prefer the declared Content-Length; fall back to the body's exact size
    // hint (chunked bodies legitimately have neither -> None).
    let content_length = header_len.or_else(|| body.size_hint().exact());

    let meta = AssetRequestMeta {
        request_id,
        session_id: session.id.clone(),
        ip,
        user_agent,
        path,
        asset_type,
        protocol,
        status,
    };

    let store = ctx.store.clone();
    let metrics = ctx.metrics.clone();
    let callback: CompleteFn = Arc::new(move |result| {
        let event = AssetDownloadEvent::from_result(&meta, result, start.elapsed().as_millis() as u64);
        metrics.record(&event);
        log_event(&event);
        store.record_asset_event_sync(event);
    });

    let tracked = TrackedBody::new(body, content_length, protocol, callback);
    Response::from_parts(parts, Body::new(tracked))
}

/// Set a fresh first-party session cookie (`HttpOnly`, `SameSite=Lax`, 1 year)
/// on a response, so a previously cookie-less client becomes a stable, high-
/// confidence session on its next request.
fn set_session_cookie(resp: &mut Response, cookie_name: &str) {
    let sid = uuid::Uuid::new_v4().to_string();
    let cookie = format!("{cookie_name}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000");
    if let Ok(v) = http::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(http::header::SET_COOKIE, v);
    }
}

/// Structured, one-line-per-event log. Follows the `asset_download` schema.
/// With `tracing-subscriber`'s JSON layer this serialises to JSON.
fn log_event(e: &AssetDownloadEvent) {
    tracing::info!(
        event = "asset_download",
        session_id = %e.session_id,
        request_id = %e.request_id,
        path = %e.path,
        protocol = e.protocol.as_str(),
        status = e.status,
        content_length = e.content_length,
        bytes_sent = e.bytes_sent,
        completion_ratio = e.completion_ratio,
        completed = e.completed,
        early_abort = e.early_abort,
        duration_ms = e.duration_ms,
        reason = e.error_kind.as_deref().unwrap_or("ok"),
        "asset_download"
    );
}
