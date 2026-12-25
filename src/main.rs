//! Example server wiring.
//!
//! Demonstrates how to plug the asset-completion signal into an existing
//! axum router:
//!   1. build a `TrackingContext` over a `BotSignalStore`;
//!   2. serve static files (here via `tower_http::services::ServeDir`);
//!   3. layer `track_assets` over the static routes (and any API routes you
//!      want counted);
//!   4. expose `GET /bot-score` and `GET /metrics`.
//!
//! Run: `cargo run` then e.g. `curl -i http://127.0.0.1:3000/static/<file>`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{routing::get, Router};
use botdetector::middleware::track_assets;
use botdetector::store::{BotSignalStore, InMemoryStore};
use botdetector::{api, TrackingContext};
use tower_http::services::ServeDir;

#[tokio::main]
async fn main() {
    // JSON structured logs (matches the `asset_download` event schema).
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let store: Arc<dyn BotSignalStore> = Arc::new(InMemoryStore::new());
    let ctx = TrackingContext::new(store);

    // A sample API route so `DirectApiAccessWithoutAssets` has something to
    // count against in the demo.
    let api_routes = Router::new().route("/api/data", get(|| async { "{\"ok\":true}" }));

    let app = Router::new()
        // Static files. ServeDir streams the file; track_assets wraps the body.
        .nest_service("/static", ServeDir::new("./public"))
        .merge(api_routes)
        // Introspection endpoints (not wrapped / not counted as API access).
        .route("/bot-score", get(api::bot_score))
        .route("/metrics", get(api::metrics))
        .route("/health", get(|| async { "ok" }))
        // The tracking middleware sees every request; it only wraps responses
        // for static assets and only counts non-asset, non-introspection paths
        // as API access.
        .layer(axum::middleware::from_fn_with_state(ctx.clone(), track_assets))
        .with_state(ctx);

    let addr = SocketAddr::from(([127, 0, 0, 1], 3000));
    tracing::info!("listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    // `into_make_service_with_connect_info` makes the peer address available to
    // the session fallback key via `ConnectInfo<SocketAddr>`.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}
