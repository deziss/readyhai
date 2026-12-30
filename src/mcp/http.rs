//! MCP over HTTP: `readyhai mcp --http [BIND]` answers the same JSON-RPC messages as the stdio
//! server, at `POST /mcp`. Only the transport is new. `handle` (the dispatcher), root confinement,
//! the SSRF guards and the `READYHAI_MCP_ALLOW_WRITES` switch are the stdio code paths, unchanged.
//!
//! Access: `Authorization: Bearer <READYHAI_MCP_TOKEN>`, compared in constant time on SHA-256
//! digests. Without a usable token the server does not start. Requests carrying an `Origin`
//! header are refused, because no browser page needs this endpoint (DNS rebinding).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Result, bail};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use super::protocol::{State as RpcState, handle, rpc_err};
use crate::serve::types::{BANNED_TOKENS, MIN_TOKEN_CHARS};

/// Address used when `--http` is given without a value: loopback only.
pub const DEFAULT_BIND: &str = "127.0.0.1:8790";
/// Environment variable that holds the bearer token for the HTTP endpoint.
pub const TOKEN_ENV: &str = "READYHAI_MCP_TOKEN";
/// Largest request body accepted on `/mcp`.
pub const MAX_BODY_BYTES: usize = 1 << 20;
/// Tool calls that may run at once. A scan can take minutes, so further calls get 429.
const MAX_CONCURRENT_CALLS: usize = 4;

/// Shared state of the endpoint: the digest of the accepted token and the call limiter.
pub struct Gate {
    digest: [u8; 32],
    slots: Semaphore,
}

/// Same policy as the REST token: long enough, printable ASCII, not a known example value.
pub fn validate_mcp_token(raw: Option<&str>) -> Result<String> {
    let t = raw.unwrap_or("");
    if t.chars().count() < MIN_TOKEN_CHARS {
        bail!(
            "{TOKEN_ENV} is not set or shorter than {MIN_TOKEN_CHARS} characters; refusing to serve MCP over HTTP (try: openssl rand -hex 24)"
        );
    }
    if !t.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("{TOKEN_ENV} must be printable ASCII without spaces (it travels in an HTTP header)");
    }
    if BANNED_TOKENS.contains(&t) {
        bail!("{TOKEN_ENV} is a publicly known example token; generate your own");
    }
    Ok(t.to_string())
}

/// The router for `POST /mcp`. Every other method on that path gets 405.
pub fn router(token: &str) -> Router {
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let gate = Arc::new(Gate {
        digest,
        slots: Semaphore::new(MAX_CONCURRENT_CALLS),
    });
    Router::new().route("/mcp", any(mcp)).with_state(gate)
}

/// Start the HTTP transport and serve until Ctrl-C.
pub fn serve_http(bind: &str) -> Result<()> {
    let token = validate_mcp_token(std::env::var(TOKEN_ENV).ok().as_deref())?;
    if !bind
        .parse::<SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
    {
        eprintln!(
            "warning: {bind} is not a loopback address; only the token protects /mcp, put TLS in front"
        );
    }
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        eprintln!("readyhai MCP over HTTP on http://{bind}/mcp");
        axum::serve(listener, router(&token))
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
        Ok(())
    })
}

async fn mcp(State(gate): State<Arc<Gate>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    if parts.method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    if parts.headers.contains_key(header::ORIGIN) {
        return plain(
            StatusCode::FORBIDDEN,
            "browser origins are not accepted on /mcp",
        );
    }
    if !token_ok(&gate, bearer(&parts.headers)) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({"error": "missing or invalid bearer token"})),
        )
            .into_response();
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_BYTES).await else {
        return plain(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body is larger than 1 MiB",
        );
    };
    let msg: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            return rpc_reply(
                StatusCode::BAD_REQUEST,
                rpc_err(Value::Null, -32700, &format!("parse error: {e}")),
            );
        }
    };
    if !msg.is_object() {
        return rpc_reply(
            StatusCode::BAD_REQUEST,
            rpc_err(Value::Null, -32600, "send one JSON-RPC message per request"),
        );
    }
    let Ok(_slot) = gate.slots.try_acquire() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "5")],
            "too many MCP calls are running; retry in a few seconds",
        )
            .into_response();
    };
    match tokio::task::spawn_blocking(move || handle(&mut RpcState::default(), msg)).await {
        Ok(Some(reply)) => Json(reply).into_response(),
        // A notification has no reply: 202 with no body, as the Streamable HTTP transport requires.
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(_) => rpc_reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            rpc_err(Value::Null, -32603, "internal error"),
        ),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

fn token_ok(gate: &Gate, presented: Option<&str>) -> bool {
    let Some(p) = presented else { return false };
    let digest: [u8; 32] = Sha256::digest(p.as_bytes()).into();
    // Fixed-length digests, folded without an early exit.
    digest
        .iter()
        .zip(gate.digest.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn rpc_reply(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}
