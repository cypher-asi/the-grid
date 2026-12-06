//! Request gatekeeping for the RPC HTTP server.
//!
//! Invariants enforced on every route (including merged service routes):
//! - A request carrying an `Origin` header is refused with 403. Browsers
//!   always send `Origin` on cross-origin requests, so this refuses them
//!   without any CORS negotiation.
//! - A request without `Authorization: Bearer <token>` matching the server
//!   token is refused with 401. The comparison is constant time over the
//!   token bytes.
//!
//! The token is never logged.

use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rand_core::{OsRng, RngCore};

use crate::error::RpcError;

/// Minimum length, in characters, of a user-supplied API key.
const MIN_API_KEY_LEN: usize = 16;

/// Number of random bytes in a generated token (hex encoded to 64 chars).
const GENERATED_TOKEN_BYTES: usize = 32;

/// The Bearer token every request must present.
#[derive(Clone)]
pub(crate) struct ApiToken(pub(crate) Arc<str>);

/// Return the token the server uses: the configured key when it is long
/// enough, or a freshly generated one when none (or an empty one) is set.
pub(crate) fn effective_api_key(configured: Option<&str>) -> Result<String, RpcError> {
    match configured {
        None | Some("") => generate_token(),
        Some(key) if key.chars().count() < MIN_API_KEY_LEN => Err(RpcError::WeakApiKey),
        Some(key) => Ok(key.to_owned()),
    }
}

/// Generate a token from 32 bytes of OS randomness, lowercase hex encoded.
pub(crate) fn generate_token() -> Result<String, RpcError> {
    let mut bytes = [0u8; GENERATED_TOKEN_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| RpcError::TokenGeneration(e.to_string()))?;
    let mut token = String::with_capacity(GENERATED_TOKEN_BYTES * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

/// Middleware: refuse any request that carries an `Origin` header.
pub(crate) async fn reject_origin(req: Request, next: Next) -> Response {
    if req.headers().contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

/// Middleware: require `Authorization: Bearer <token>`.
pub(crate) async fn require_bearer(
    State(token): State<ApiToken>,
    req: Request,
    next: Next,
) -> Response {
    if !is_authorized(req.headers(), &token.0) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

fn is_authorized(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|presented| constant_time_eq(presented.as_bytes(), token.as_bytes()))
}

/// Compare two byte strings without short-circuiting on the first
/// difference. Lengths are compared first; the token length is not secret.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_is_64_lowercase_hex_chars() {
        let token = generate_token().unwrap();
        assert_eq!(token.len(), 64);
        assert!(token
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    }

    #[test]
    fn generated_tokens_differ() {
        assert_ne!(generate_token().unwrap(), generate_token().unwrap());
    }

    #[test]
    fn missing_or_empty_key_generates_token() {
        for configured in [None, Some("")] {
            let key = effective_api_key(configured).unwrap();
            assert_eq!(key.len(), 64);
        }
    }

    #[test]
    fn short_key_is_refused() {
        let err = effective_api_key(Some("fifteen-chars!!")).unwrap_err();
        assert!(matches!(err, RpcError::WeakApiKey));
    }

    #[test]
    fn long_enough_key_is_used_verbatim() {
        let key = effective_api_key(Some("sixteen-chars!!!")).unwrap();
        assert_eq!(key, "sixteen-chars!!!");
    }

    #[test]
    fn constant_time_eq_cases() {
        let cases: [(&[u8], &[u8], bool); 4] = [
            (b"abc", b"abc", true),
            (b"abc", b"abd", false),
            (b"abc", b"abcd", false),
            (b"", b"", true),
        ];
        for (a, b, expected) in cases {
            assert_eq!(constant_time_eq(a, b), expected, "{a:?} vs {b:?}");
        }
    }
}
