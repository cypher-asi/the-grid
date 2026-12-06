//! The JSON-RPC HTTP server.
//!
//! Security model (Phase 2 hardening):
//! - Binds to loopback only ([`validate_bind_addr`]).
//! - Every route, including a merged service router, requires a Bearer
//!   token; a random one is generated when none is configured.
//! - Any request with an `Origin` header is refused (no CORS).

mod auth;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{middleware, Json, Router};
use tower_http::timeout::TimeoutLayer;
use tracing::info;

use crate::config::RpcConfig;
use crate::dispatch::{self, JsonRpcRequest};
use crate::error::RpcError;
use crate::{NodeStatus, SectorDispatch};

use auth::ApiToken;

/// Maximum accepted request body size.
const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;

/// Per-request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct AppState {
    handler: Arc<dyn SectorDispatch>,
    node_status: Option<Arc<dyn NodeStatus>>,
    requests_total: Arc<AtomicU64>,
}

/// Refuse a bind address whose IP is not loopback.
///
/// The RPC server only serves local clients; exposing it on another
/// interface needs a reverse proxy that terminates TLS.
pub fn validate_bind_addr(addr: SocketAddr) -> Result<(), RpcError> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(RpcError::NonLoopbackBind(addr))
    }
}

/// A running JSON-RPC HTTP server.
pub struct RpcServer {
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
    requests_total: Arc<AtomicU64>,
    bind_addr: SocketAddr,
    api_key: String,
}

impl RpcServer {
    /// Start the RPC server with the given config, sector dispatch handler,
    /// an optional node-status provider, and an optional service router to
    /// merge into the HTTP server.
    ///
    /// Fails with [`RpcError::NonLoopbackBind`] when `config.bind_addr` is
    /// not loopback, and with [`RpcError::WeakApiKey`] when a configured
    /// key is shorter than 16 characters. When no key (or an empty one) is
    /// configured, a random token is generated; read it with
    /// [`RpcServer::api_key`].
    pub async fn start(
        config: &RpcConfig,
        handler: Arc<dyn SectorDispatch>,
        node_status: Option<Arc<dyn NodeStatus>>,
        service_router: Option<Router>,
    ) -> Result<Self, RpcError> {
        validate_bind_addr(config.bind_addr)?;
        let api_key = auth::effective_api_key(config.api_key.as_deref())?;

        let requests_total = Arc::new(AtomicU64::new(0));
        let state = AppState {
            handler,
            node_status,
            requests_total: Arc::clone(&requests_total),
        };
        let app = build_router(state, ApiToken(Arc::from(api_key.as_str())), service_router);

        let listener = tokio::net::TcpListener::bind(config.bind_addr)
            .await
            .map_err(RpcError::Bind)?;
        let actual_addr = listener.local_addr().map_err(RpcError::Bind)?;
        info!(addr = %actual_addr, "RPC server listening");

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .ok();
        });

        Ok(Self {
            shutdown_tx: Some(shutdown_tx),
            handle: Some(handle),
            requests_total,
            bind_addr: actual_addr,
            api_key,
        })
    }

    /// Total number of authenticated JSON-RPC requests received.
    pub fn requests_total(&self) -> u64 {
        self.requests_total.load(Ordering::Relaxed)
    }

    /// The address the server is listening on.
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// The effective Bearer token clients must send, either the configured
    /// key or the one generated at start.
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// Gracefully shut down the RPC server.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        info!("RPC server shut down");
    }
}

/// Build the full HTTP router: `/rpc` plus the optional service router,
/// wrapped (outermost first) in the timeout, the `Origin` refusal, the
/// token check and the body limit.
pub(crate) fn build_router(
    state: AppState,
    token: ApiToken,
    service_router: Option<Router>,
) -> Router {
    let mut app = Router::new()
        .route("/rpc", post(rpc_handler))
        .with_state(state);

    if let Some(svc_router) = service_router {
        app = app.merge(svc_router);
    }

    app.layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(token, auth::require_bearer))
        .layer(middleware::from_fn(auth::reject_origin))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::GATEWAY_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
}

async fn rpc_handler(State(state): State<AppState>, body: axum::body::Bytes) -> impl IntoResponse {
    state.requests_total.fetch_add(1, Ordering::Relaxed);

    let request: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (StatusCode::OK, Json(dispatch::parse_error(&e.to_string()))).into_response();
        }
    };

    let response = dispatch::dispatch(&*state.handler, state.node_status.as_deref(), &request);
    (StatusCode::OK, Json(response)).into_response()
}
