use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use grid_core::{SectorLogLengthResponse, SectorRequest, SectorResponse};
use serde_json::Value;
use tower::ServiceExt;

use super::{build_router, validate_bind_addr, ApiToken, AppState, RpcServer};
use crate::config::RpcConfig;
use crate::error::RpcError;
use crate::SectorDispatch;

const TOKEN: &str = "test-token-0123456789abcdef";
const EVIL_ORIGIN: &str = "https://evil.example";

struct MockHandler;

impl SectorDispatch for MockHandler {
    fn dispatch(&self, req: &SectorRequest) -> SectorResponse {
        match req {
            SectorRequest::LogLength(_) => SectorResponse::LogLength(SectorLogLengthResponse {
                length: 7,
                error_code: None,
            }),
            _ => unimplemented!("MockHandler: unsupported request"),
        }
    }
}

fn mock_state() -> AppState {
    AppState {
        handler: Arc::new(MockHandler),
        node_status: None,
        requests_total: Arc::new(AtomicU64::new(0)),
    }
}

fn service_router() -> Router {
    Router::new().route("/svc/health", get(|| async { "ok" }))
}

fn app() -> Router {
    build_router(
        mock_state(),
        ApiToken(Arc::from(TOKEN)),
        Some(service_router()),
    )
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

fn rpc_body(method: &str) -> Body {
    let program_id: Vec<u8> = vec![1; 32];
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": {"program_id": program_id, "sector_id": [2, 3, 4]},
    });
    Body::from(body.to_string())
}

fn rpc_request(method: &str, authorization: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/rpc")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(value) = authorization {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    builder.body(rpc_body(method)).unwrap()
}

async fn send(request: Request<Body>) -> Response {
    app().oneshot(request).await.unwrap()
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn has_cors_headers(response: &Response) -> bool {
    response
        .headers()
        .keys()
        .any(|name| name.as_str().starts_with("access-control-"))
}

#[tokio::test]
async fn rpc_without_authorization_is_401() {
    let response = send(rpc_request("sector.logLength", None)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rpc_with_wrong_token_is_401() {
    let response = send(rpc_request("sector.logLength", Some("Bearer wrong-token"))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rpc_with_basic_scheme_is_401() {
    let response = send(rpc_request("sector.logLength", Some("Basic xyz"))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rpc_with_correct_token_returns_jsonrpc_result() {
    let response = send(rpc_request("sector.logLength", Some(&bearer()))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 1);
    assert_eq!(body["result"]["LogLength"]["length"], 7);
}

#[tokio::test]
async fn kv_put_with_correct_token_is_method_not_found() {
    let response = send(rpc_request("kv.put", Some(&bearer()))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert!(body.get("result").is_none());
    assert_eq!(body["error"]["code"], -32601);
}

#[tokio::test]
async fn request_with_origin_is_403_even_with_token() {
    let mut request = rpc_request("sector.logLength", Some(&bearer()));
    request
        .headers_mut()
        .insert(header::ORIGIN, EVIL_ORIGIN.parse().unwrap());
    let response = send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!has_cors_headers(&response));
}

#[tokio::test]
async fn origin_is_checked_before_auth() {
    let mut request = rpc_request("sector.logLength", None);
    request
        .headers_mut()
        .insert(header::ORIGIN, EVIL_ORIGIN.parse().unwrap());
    let response = send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn options_preflight_with_origin_is_403_without_cors_headers() {
    let request = Request::builder()
        .method(Method::OPTIONS)
        .uri("/rpc")
        .header(header::ORIGIN, EVIL_ORIGIN)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();
    let response = send(request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!has_cors_headers(&response));
}

fn health_request(authorization: Option<&str>, origin: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method(Method::GET).uri("/svc/health");
    if let Some(value) = authorization {
        builder = builder.header(header::AUTHORIZATION, value);
    }
    if let Some(value) = origin {
        builder = builder.header(header::ORIGIN, value);
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn service_route_without_token_is_401() {
    let response = send(health_request(None, None)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn service_route_with_token_is_200() {
    let response = send(health_request(Some(&bearer()), None)).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn service_route_with_origin_is_403() {
    let response = send(health_request(Some(&bearer()), Some(EVIL_ORIGIN))).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_path_is_gated_like_every_route() {
    let cases = [
        (None, Some(EVIL_ORIGIN), StatusCode::FORBIDDEN),
        (None, None, StatusCode::UNAUTHORIZED),
        (Some(bearer()), None, StatusCode::NOT_FOUND),
    ];
    for (authorization, origin, expected) in cases {
        let mut builder = Request::builder().uri("/does-not-exist");
        if let Some(value) = &authorization {
            builder = builder.header(header::AUTHORIZATION, value);
        }
        if let Some(value) = origin {
            builder = builder.header(header::ORIGIN, value);
        }
        let response = send(builder.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), expected, "{authorization:?} {origin:?}");
    }
}

#[test]
fn validate_bind_addr_cases() {
    let cases = [
        ("127.0.0.1:4690", true),
        ("[::1]:4690", true),
        ("0.0.0.0:4690", false),
        ("[::]:4690", false),
        ("192.168.1.10:4690", false),
    ];
    for (addr, ok) in cases {
        let result = validate_bind_addr(addr.parse().unwrap());
        assert_eq!(result.is_ok(), ok, "{addr}");
    }
}

fn config(bind_addr: &str, api_key: Option<&str>) -> RpcConfig {
    RpcConfig {
        enabled: true,
        bind_addr: bind_addr.parse().unwrap(),
        api_key: api_key.map(str::to_owned),
    }
}

async fn start(config: &RpcConfig) -> Result<RpcServer, RpcError> {
    RpcServer::start(config, Arc::new(MockHandler), None, None).await
}

#[tokio::test]
async fn start_refuses_non_loopback_bind() {
    let result = start(&config("0.0.0.0:0", None)).await;
    assert!(matches!(result, Err(RpcError::NonLoopbackBind(_))));
}

#[tokio::test]
async fn start_refuses_weak_api_key() {
    let result = start(&config("127.0.0.1:0", Some("short"))).await;
    assert!(matches!(result, Err(RpcError::WeakApiKey)));
}

#[tokio::test]
async fn start_on_loopback_generates_token_and_shuts_down() {
    let server = start(&config("127.0.0.1:0", Some(""))).await.unwrap();
    assert!(server.bind_addr().ip().is_loopback());
    assert_eq!(server.api_key().len(), 64);
    server.shutdown().await;
}

#[tokio::test]
async fn start_uses_configured_api_key() {
    let server = start(&config("127.0.0.1:0", Some(TOKEN))).await.unwrap();
    assert_eq!(server.api_key(), TOKEN);
    server.shutdown().await;
}
