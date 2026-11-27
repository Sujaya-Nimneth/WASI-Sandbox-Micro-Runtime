#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Axum HTTP/SSE/WebSocket control plane library for the WASI Sandbox Micro-Runtime.

pub mod config;
pub mod guard;
pub mod presets;
pub mod routes;
pub mod state;
pub mod ws;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderValue;
use axum::routing::{get, post};
use dashmap::DashMap;
use sandbox_core::{RuntimeConfig, SandboxRuntime};
use sandbox_policy::ServerPolicyLimits;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;

pub use config::ServerConfig;
pub use presets::PresetRegistry;
pub use state::AppState;

/// Builds [`AppState`] from [`ServerConfig`], loading all presets and initializing [`SandboxRuntime`].
pub fn init_app_state(cfg: &ServerConfig) -> anyhow::Result<AppState> {
    let presets = Arc::new(PresetRegistry::load_from_dir(&cfg.guests_dir)?);
    let runtime = Arc::new(SandboxRuntime::new(RuntimeConfig {
        max_concurrency: cfg.max_concurrency,
        ..RuntimeConfig::default()
    })?);

    Ok(AppState {
        runtime,
        presets,
        limits: ServerPolicyLimits::default(),
        max_upload_bytes: cfg.max_upload_bytes,
        runs: Arc::new(DashMap::new()),
        static_dir: cfg.static_dir.clone(),
    })
}

/// Assembles the full `axum::Router` with API endpoints, upload caps, security headers, and SPA fallback.
pub fn build_router(state: AppState) -> Router {
    let body_cap = state.max_upload_bytes + 512 * 1024;

    let api = Router::new()
        .route("/api/v1/health", get(routes::health))
        .route("/api/v1/presets", get(routes::list_presets))
        .route("/api/v1/policy/schema", get(routes::policy_schema))
        .route("/api/v1/runs", post(routes::create_run))
        .route("/api/v1/runs/{id}/stream", get(routes::stream_run))
        .route("/api/v1/ws", get(ws::ws_handler));

    let mut router = api;
    let index_html = state.static_dir.join("index.html");
    if state.static_dir.exists() && index_html.exists() {
        let serve = ServeDir::new(&state.static_dir).fallback(ServeFile::new(index_html));
        router = router.fallback_service(serve);
    }

    router
        .layer(DefaultBodyLimit::max(body_cap))
        .layer(CorsLayer::permissive())
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .with_state(state)
}
