//! Transports for the JSON-RPC surface.
//!
//! `/api/ws` — the webmail's streaming socket (one JSON-RPC request per
//! text frame, one response frame back, notifications produce nothing).
//! Upgraded for this origin only (`same_origin_or_no_origin`): a page
//! on another origin gets no socket.
//! `/api/mcp` — HTTP POST for agents: the same dispatch, one shot, the
//! MCP tool vocabulary (`tools/list`, `tools/call`) mapped onto it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use plana::jsonrpc::{error_codes, Frame, FrameError, FrameId, JsonRpcError, WireKind, WireMode};
use plana_rpc_server::{Features, NEGOTIATE_METHOD, PROTOCOL_VERSION};
use serde_json::{json, Value};
use url::Url;

use crate::rpc::{self, ProtocolError, RpcOutcome, WsContext};
use crate::session::SessionStore;
use crate::state::AppState;

/// Shared handle: the session store lives beside the app state.
#[derive(Clone)]
pub struct RpcSurface {
    /// The application state.
    pub app: AppState,
    /// Login sessions for both transports.
    pub sessions: Arc<SessionStore>,
}

/// The WebSocket upgrade handler.
///
/// The upgrade is granted to this origin only (`same_origin_or_no_origin`):
/// a WebSocket is not covered by CORS, so without the check a page on any
/// other origin could open one here and speak into the dispatch table.
///
/// # Errors
///
/// Returns an axum response (never a Rust error): the upgrade either
/// proceeds, is refused with 403 before the handshake, or the handshake
/// failed at the HTTP layer before this returns.
pub async fn ws_handler(
    State(surface): State<RpcSurface>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    addr: axum::extract::ConnectInfo<std::net::SocketAddr>,
) -> Response {
    // MUT:ws-same-origin — a browser page on another origin must not get
    // a socket here: checked before the handshake, from the request's own
    // `Origin` and `Host`.
    if !same_origin_or_no_origin(&headers) {
        return (StatusCode::FORBIDDEN, "cross-origin websocket refused").into_response();
    }
    let ip = client_ip(&headers, addr.0);
    ws.on_upgrade(move |socket| ws_loop(surface, Some(ip), socket))
}

/// The client address behind the connection: the LAST `X-Forwarded-For`
/// entry when the front proxy appended one (the proxy appends the peer it
/// saw, so the last entry is the one it vouches for — earlier entries are
/// client-controlled and spoofable), else the socket peer itself.
fn client_ip(headers: &HeaderMap, peer: std::net::SocketAddr) -> String {
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(last) = forwarded.rsplit(',').next() {
            let candidate = last.trim();
            if !candidate.is_empty() {
                return candidate.to_owned();
            }
        }
    }
    peer.ip().to_string()
}

/// Whether a browser may upgrade this connection: every `Origin` the
/// request names is the `Host` it was sent to (the SPA, same origin), or
/// there is none — a non-browser client (the MCP/WS tooling) sends no
/// `Origin` at all. `Origin: null` is a named origin like any other and
/// never matches; an `Origin` without a `Host` to compare against is
/// refused too (nothing proves it is ours).
fn same_origin_or_no_origin(headers: &HeaderMap) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(first) = origins.next() else {
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    std::iter::once(first).chain(origins).all(|origin| {
        origin
            .to_str()
            .is_ok_and(|origin| is_same_origin(origin, host))
    })
}

/// Whether `origin` (an `Origin` header value) is the origin of the
/// `Host` header `host`: same name and same port. Only the authority is
/// compared — the scheme is the reverse proxy's business (it terminates
/// TLS in front of this service), so it is not seen here and not asked.
/// The `Host` is compared as received, so a reverse proxy in front must
/// pass the original `Host` through to ayane (Caddy's default for
/// `reverse_proxy`; nginx needs `proxy_set_header Host $host;`) —
/// otherwise every browser WebSocket upgrade is refused with 403;
/// non-browser clients without an `Origin` header are unaffected.
fn is_same_origin(origin: &str, host: &str) -> bool {
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some((host_name, host_port)) = split_host(host) else {
        return false;
    };
    // A port the scheme makes the default goes unnamed on both sides.
    let default_port = match parsed.scheme() {
        "https" => Some(443),
        _ => Some(80),
    };
    parsed.host_str().is_some_and(|name| {
        name.eq_ignore_ascii_case(&host_name)
            && parsed.port() == host_port.filter(|port| Some(*port) != default_port)
    })
}

/// The name and port a `Host` header names (`mail.example`,
/// `mail.example:3023`, `[::1]:3023`), spelled the way `url` spells a
/// host (an IPv6 literal keeps its brackets); `None` when it names no
/// host.
fn split_host(raw: &str) -> Option<(String, Option<u16>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(bracketed) = raw.strip_prefix('[') {
        let end = bracketed.find(']')?;
        let name = format!("[{}]", bracketed[..end].to_ascii_lowercase());
        let port = bracketed[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse().ok());
        return Some((name, port));
    }
    // `name:port`; a port that is not one names no host at all.
    Some(match raw.rsplit_once(':') {
        Some((name, port)) => (name.to_ascii_lowercase(), Some(port.parse().ok()?)),
        None => (raw.to_ascii_lowercase(), None),
    })
}

async fn ws_loop(surface: RpcSurface, ip: Option<String>, mut socket: WebSocket) {
    let mut ctx = WsContext::new();
    ctx.remote_ip = ip;
    while let Some(Ok(frame)) = socket.recv().await {
        let Message::Text(text) = frame else {
            continue; // binary/ping frames are not part of the contract
        };
        let reply = handle_one(&surface, &mut ctx, &text).await;
        if let Some(payload) = reply {
            if socket.send(Message::Text(payload.into())).await.is_err() {
                break;
            }
        }
    }
}

/// Handle one text frame; `None` for notifications (no `id`).
async fn handle_one(surface: &RpcSurface, ctx: &mut WsContext, text: &str) -> Option<String> {
    handle_one_inner(surface, ctx, text).await
}

/// Test seam: the same handler without the socket.
#[doc(hidden)]
pub async fn handle_one_for_tests(
    surface: &RpcSurface,
    ctx: &mut WsContext,
    text: &str,
) -> Option<String> {
    handle_one(surface, ctx, text).await
}

async fn handle_one_inner(surface: &RpcSurface, ctx: &mut WsContext, text: &str) -> Option<String> {
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(e) => {
            return Some(
                json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                })
                .to_string(),
            )
        }
    };
    let wire = &surface.app.wire;
    // Does the peer claim the kind dialect? An error about a frame rides
    // the dialect the frame arrived in (plana-rpc-server's reply encoder
    // does the same for the family).
    let inbound_kind = value.get("kind").is_some();
    // MUT:wire-classify — the classification is plana's, not this crate's:
    // a shape plana calls ambiguous is exactly the shape the family
    // counts, and a shape plana refuses in `strict` is exactly the frame
    // the migration's end refuses. Re-deriving the rules here would drift
    // from RpcServer and split the family dialect in two.
    let parsed = match Frame::parse_value(value.clone(), wire.mode) {
        Ok(parsed) => parsed,
        Err(error) => {
            let id = raw_frame_id(&value).unwrap_or(FrameId::Null);
            return Some(error_reply_text(
                inbound_kind && wire.mode != WireMode::Legacy,
                id,
                error.to_jsonrpc_error(),
            ));
        }
    };
    if parsed.legacy {
        // MUT:wire-legacy-count — deleting this arm keeps old frames
        // answered (the dispatch below is dialect-blind) but freezes the
        // counter: `legacy_frames` is THE gate the `strict` cutover is
        // judged by, and a frozen counter reads as "no old peer left" while
        // the webui still speaks the old shape.
        wire.bump_legacy();
    }
    if parsed.ambiguous {
        // MUT:wire-ambiguous-count — deleting this arm reds the ambiguous
        // pin: contradictory legacy members (a method with a result, both
        // result and error, wire-only members) must stay visible in health,
        // or a client bug that silently drops a member stays invisible
        // until a member is lost for real.
        wire.bump_ambiguous();
        // Family law (plana connection.rs:593): a frame pairing
        // contradictory members would be read twice — once as a request,
        // once as its own result — so it is refused instead of silently
        // dropping a member.
        let id = parsed.frame.id.clone().unwrap_or(FrameId::Null);
        let error = FrameError::new(
            plana::jsonrpc::FrameReason::InvalidShape,
            "legacy frame carries contradictory JSON-RPC members",
        )
        .to_jsonrpc_error();
        return Some(error_reply_text(false, id, error));
    }
    // The reply rides the caller's dialect: a legacy request keeps the old
    // envelope (an old peer must not learn a new shape mid-migration), a
    // kind call gets a kind reply. `legacy` never emits kind; `strict`
    // never parsed a legacy frame to get here (evernight gateway parity).
    let emit_kind = wire.mode != WireMode::Legacy && !parsed.legacy;
    let frame = parsed.frame;
    let Some(id) = frame.id.clone() else {
        // A legacy notification or a kind `event`: accepted, never
        // answered — the shape this surface has always had.
        return None;
    };
    let method = frame.method.clone().unwrap_or_default();
    let params = frame.params.clone().unwrap_or_else(|| json!({}));

    // The handshake is answered here, not dispatched: the dispatch table is
    // the mail surface, `rpc.negotiate` is the wire's own method —
    // plana-rpc-server intercepts it the same way (server.rs:896).
    if method == NEGOTIATE_METHOD {
        return Some(negotiate_reply(wire.mode, id, &params, emit_kind));
    }
    if frame.kind != WireKind::Call {
        // A `reply` / `op` frame has no meaning on this face (no reverse
        // calls, no deferred ops): refused as an invalid request — the same
        // code the old handler answered a frame that carried an id but no
        // method.
        return Some(error_reply_text(
            emit_kind,
            id,
            JsonRpcError::new(
                error_codes::INVALID_REQUEST,
                "unsupported frame on this surface",
            ),
        ));
    }

    let outcome = rpc::dispatch(&surface.app, &surface.sessions, ctx, &method, params).await;
    Some(dialect_reply(emit_kind, id, outcome))
}

/// The `id` member a raw frame carried, when it is a shape a reply may
/// echo (the family echoes it so a caller can correlate the refusal).
fn raw_frame_id(value: &Value) -> Option<FrameId> {
    match value.get("id")? {
        Value::Null => Some(FrameId::Null),
        Value::String(value) => Some(FrameId::String(value.clone())),
        Value::Number(number) => number.as_i64().map(FrameId::Number),
        _ => None,
    }
}

fn protocol_reply(id: Option<Value>, code: i32, message: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
    .to_string()
}

/// The WS face's wire state: the dialect this boot answers in, plus the
/// two counters the dual-read migration is judged by. The classification
/// itself is plana's (`Frame::parse_value`); the counters live here only
/// because plana-rpc-server's own `WireMetrics` bumps are crate-private —
/// this face is the minimal compat layer, not a full `RpcServer` takeover.
pub struct WireFace {
    /// The dialect `Config::from_lookup` pinned at boot.
    pub mode: WireMode,
    legacy_frames: AtomicU64,
    ambiguous_frames: AtomicU64,
}

impl WireFace {
    /// A face answering in `mode`, counters at zero.
    #[must_use]
    pub fn new(mode: WireMode) -> Self {
        Self {
            mode,
            legacy_frames: AtomicU64::new(0),
            ambiguous_frames: AtomicU64::new(0),
        }
    }

    /// The migration default, shared behind an `Arc`: what a fixture that
    /// does not care about the dialect gets.
    #[must_use]
    pub fn dual() -> Arc<Self> {
        Arc::new(Self::new(WireMode::Dual))
    }

    fn bump_legacy(&self) {
        self.legacy_frames.fetch_add(1, Ordering::Relaxed);
    }

    fn bump_ambiguous(&self) {
        self.ambiguous_frames.fetch_add(1, Ordering::Relaxed);
    }

    /// The `/api/health` slice: the dialect and the migration counters.
    #[must_use]
    pub fn health(&self) -> crate::WireHealth {
        crate::WireHealth {
            mode: wire_mode_name(self.mode).to_owned(),
            legacy_frames: self.legacy_frames.load(Ordering::Relaxed),
            ambiguous_frames: self.ambiguous_frames.load(Ordering::Relaxed),
        }
    }
}

/// The snake_case spelling the wire itself carries: `rpc.negotiate`'s
/// `wire_mode` member and `/api/health`'s `wire.mode` agree by
/// construction, so a health scraper and a negotiating client can never
/// read two names for one dialect.
#[must_use]
fn wire_mode_name(mode: WireMode) -> &'static str {
    match mode {
        WireMode::Legacy => "legacy",
        WireMode::Dual => "dual",
        WireMode::Strict => "strict",
    }
}

/// The `FrameId` a legacy envelope echoes: the old handler echoed the
/// request's id member verbatim, and the migration must not teach an old
/// peer a new id shape.
#[must_use]
fn frame_id_value(id: &FrameId) -> Value {
    match id {
        FrameId::Null => Value::Null,
        FrameId::String(value) => json!(value),
        FrameId::Number(value) => json!(value),
    }
}

/// Serialize one kind frame for the socket.
fn kind_text(frame: Frame) -> String {
    serde_json::to_string(&frame).unwrap_or_else(|_| {
        json!({
            "jsonrpc": "2.0",
            "kind": "reply",
            "id": null,
            "error": { "code": -32603, "message": "reply encoding failed" },
        })
        .to_string()
    })
}

/// Answer `outcome` in the caller's dialect.
fn dialect_reply(emit_kind: bool, id: FrameId, outcome: RpcOutcome) -> String {
    match outcome {
        RpcOutcome::Result(result) => {
            if emit_kind {
                kind_text(Frame::reply_with_id(id, result))
            } else {
                json!({ "jsonrpc": "2.0", "id": frame_id_value(&id), "result": result }).to_string()
            }
        }
        RpcOutcome::App(err) => error_reply_text(
            emit_kind,
            id,
            // The app-error code the WS face has always answered with.
            JsonRpcError::new(-32000, err.to_string()),
        ),
        RpcOutcome::Protocol(ProtocolError { code, message }) => {
            error_reply_text(emit_kind, id, JsonRpcError::new(i64::from(code), message))
        }
    }
}

/// One error reply, in the caller's dialect (a kind error reply with a
/// null id is only ever an invalid-request about a frame, which is exactly
/// the null-id case the wire law allows).
fn error_reply_text(emit_kind: bool, id: FrameId, error: JsonRpcError) -> String {
    if emit_kind {
        kind_text(Frame::reply_error_with_id(id, error))
    } else {
        json!({ "jsonrpc": "2.0", "id": frame_id_value(&id), "error": error }).to_string()
    }
}

/// What this face advertises in the handshake: kind frames only. The
/// dispatch table has no deferred ops and no client-event surface, so
/// advertising `op` would promise frames `handle_one` refuses.
const ADVERTISED_FEATURES: Features = Features::KIND;

/// `rpc.negotiate` — the handshake plana-rpc-server answers on every face:
/// what this build speaks, what the peer declared, and the dialect it will
/// answer in. The result mirrors `plana_rpc_server::wire::
/// negotiation_result` field-for-field so the family rpc-client reads one
/// shape everywhere.
fn negotiate_reply(mode: WireMode, id: FrameId, params: &Value, emit_kind: bool) -> String {
    match negotiate_result(params, mode) {
        Ok(result) => {
            if emit_kind {
                kind_text(Frame::reply_with_id(id, result))
            } else {
                json!({ "jsonrpc": "2.0", "id": frame_id_value(&id), "result": result }).to_string()
            }
        }
        Err(error) => error_reply_text(emit_kind, id, error),
    }
}

/// The handshake answer body, or the invalid-params error a bad params
/// object earns (unknown feature name, an unsupported protocol_version).
fn negotiate_result(params: &Value, mode: WireMode) -> Result<Value, JsonRpcError> {
    let declared = parse_negotiation(params)?;
    Ok(json!({
        "protocol_version": PROTOCOL_VERSION,
        "features": ADVERTISED_FEATURES.names(),
        "client_features": declared.names(),
        "wire_mode": wire_mode_name(mode),
    }))
}

/// Validate an `rpc.negotiate` params object and return the declared set.
/// The family law plana-rpc-server enforces (`wire.rs::parse_negotiation`),
/// spelled out here because that function is crate-private: a peer
/// declaring `op` or `reverse-call` necessarily reads kind frames, since
/// those paths answer in kind.
fn parse_negotiation(params: &Value) -> Result<Features, JsonRpcError> {
    #[derive(serde::Deserialize)]
    struct NegotiateParams {
        #[serde(default)]
        protocol_version: Option<u32>,
        #[serde(default)]
        features: Vec<String>,
    }
    let parsed: NegotiateParams = serde_json::from_value(params.clone()).map_err(|error| {
        JsonRpcError::new(
            error_codes::INVALID_PARAMS,
            format!("negotiate params: {error}"),
        )
    })?;
    if let Some(version) = parsed.protocol_version {
        if version != PROTOCOL_VERSION {
            return Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("unsupported protocol_version {version}"),
            )
            .with_data(json!({ "protocol_version": PROTOCOL_VERSION })));
        }
    }
    let mut declared = Features::default();
    for name in parsed.features {
        let Some(feature) = Features::from_name(&name) else {
            return Err(JsonRpcError::new(
                error_codes::INVALID_PARAMS,
                format!("unknown feature {name:?}"),
            ));
        };
        declared.insert(feature);
    }
    if declared.contains(Features::OP) || declared.contains(Features::REVERSE_CALL) {
        declared.insert(Features::KIND);
    }
    Ok(declared)
}

/// `POST /api/mcp` — MCP's JSON-RPC over plain HTTP for agents.
///
/// Auth: `Authorization: Bearer <admin-token>` or `X-Admin-Token`; agent
/// tooling never holds mailbox passwords.
///
/// # Errors
///
/// Returns a JSON-RPC error response (HTTP 200) for every RPC-level
/// failure; transport-level problems answer 401.
pub async fn mcp_handler(
    State(surface): State<RpcSurface>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let presented = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_owned)
        });
    // Two accepted credentials: the env admin token (the operator's own
    // access) and the state-configured MCP token (the agent surface,
    // rotatable from the admin page). The MCP token also gates the tool
    // list: a caller holding it may only reach the enabled tools.
    let mcp_config = surface
        .app
        .store
        .load()
        .ok()
        .map(|stored| stored.desired.mcp)
        .unwrap_or_default();
    let constant_time_eq = |a: &str, b: &str| {
        a.len() == b.len()
            && a.bytes()
                .zip(b.bytes())
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0
    };
    let presented = presented.as_deref();
    let admin_authed = matches!(
        (surface.app.config.admin_token.as_deref(), presented),
        (Some(a), Some(b)) if constant_time_eq(a, b)
    );
    let mcp_authed = !mcp_config.token.is_empty()
        && presented.is_some_and(|b| constant_time_eq(&mcp_config.token, b));
    if !admin_authed && !mcp_authed {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            Json(json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32000, "message": "Admin.Forbidden: admin token required" }
            })),
        )
            .into_response();
    }
    // An MCP-token caller is confined to the configured tool surface; the
    // admin token keeps the whole dispatch table.
    let tool_gate: Option<Vec<String>> = if mcp_authed && !admin_authed {
        Some(mcp_config.tools.clone())
    } else {
        None
    };

    // The agent surface runs with an admin context pinned to the socket.
    // An MCP-token caller (not the admin token) gets a session minted from
    // the MCP token itself — the dispatch table's admin gates see a valid
    // admin session, and the tool gate below confines what it can reach.
    let mut ctx = WsContext::new();
    let credential = if admin_authed {
        surface.app.config.admin_token.clone()
    } else {
        Some(mcp_config.token.clone())
    };
    if let Ok((token, _)) = surface
        .sessions
        .admin_login(credential.as_deref(), presented.unwrap_or_default())
    {
        ctx.token = Some(token);
    }

    let request: Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(e) => {
            return Json(json!({
                "jsonrpc": "2.0", "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            }))
            .into_response()
        }
    };
    let id = request.get("id").cloned();
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        let reply: Value = serde_json::from_str(&protocol_reply(id, -32600, "missing method"))
            .expect("valid json");
        return Json(reply).into_response();
    };
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

    // MCP vocabulary: initialize + tools/list + tools/call map onto the
    // dispatch table's native methods.
    let (method, params) = match method {
        "initialize" => ("session.ping", json!({})),
        "tools/list" => {
            // The catalog answers the configured surface: an MCP-token
            // caller sees only the enabled tools (the admin token sees
            // everything).
            let tools = match &tool_gate {
                Some(enabled) => mcp_tools()
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|tool| {
                        tool.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(|name| enabled.contains(&name.to_owned()))
                    })
                    .collect::<Vec<_>>(),
                None => mcp_tools().as_array().cloned().unwrap_or_default(),
            };
            return Json(json!({
                "jsonrpc": "2.0", "id": id,
                "result": { "tools": tools }
            }))
            .into_response();
        }
        "tools/call" => {
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let tool = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let native = mcp_native_name(tool);
            if let Some(enabled) = &tool_gate {
                let exposed = enabled
                    .iter()
                    .any(|candidate| mcp_native_name(candidate) == native);
                if !exposed {
                    return Json(json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32601, "message": format!("tool not enabled: {tool}") }
                    }))
                    .into_response();
                }
            }
            (native, args)
        }
        // Raw native method names are the S0 hole: the MCP-token caller
        // holds a full admin session, so anything not explicitly enabled
        // MUST be refused here — the dispatch table has no idea which
        // credential the request arrived on.
        other => {
            if let Some(enabled) = &tool_gate {
                let exposed = enabled
                    .iter()
                    .any(|candidate| mcp_native_name(candidate) == other);
                if !exposed {
                    return Json(json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32601, "message": format!("tool not enabled: {other}") }
                    }))
                    .into_response();
                }
            }
            (other, params)
        }
    };

    let outcome = rpc::dispatch(&surface.app, &surface.sessions, &mut ctx, method, params).await;
    let body = match outcome {
        RpcOutcome::Result(result) => json!({
            "jsonrpc": "2.0", "id": id,
            "result": { "content": [ { "type": "text", "text": result.to_string() } ], "isError": false }
        }),
        RpcOutcome::App(err) => json!({
            "jsonrpc": "2.0", "id": id,
            "result": { "content": [ { "type": "text", "text": err.to_string() } ], "isError": true }
        }),
        RpcOutcome::Protocol(e) => json!({
            "jsonrpc": "2.0", "id": id,
            "error": { "code": e.code, "message": e.message }
        }),
    };
    Json(body).into_response()
}

/// MCP tool name → dispatch method (v1: everything admin-scoped).
fn mcp_native_name(tool: &str) -> &str {
    match tool {
        "dns.check" => "dns.check",
        "state.get" => "admin.state.get",
        "state.put" => "admin.state.put",
        "apply" => "admin.apply",
        other => other,
    }
}

/// The v1 MCP tool catalog.
#[must_use]
pub fn mcp_tools() -> Value {
    json!([
        { "name": "state.get", "description": "Read the current desired mail state (domains, accounts, aliases, policy)." },
        { "name": "state.put", "description": "Replace the desired state (same schema as state.get plus account passwords)." },
        { "name": "apply", "description": "Render the desired state into engine configuration and reload the daemons." },
        { "name": "dns.check", "description": "Run the DNS wizard (MX/SPF/DKIM/DMARC/PTR) against the hosted domains." },
    ])
}

#[cfg(test)]
mod client_ip_tests {
    use super::*;
    use std::net::SocketAddr;

    fn peer() -> SocketAddr {
        "127.0.0.1:50123".parse().expect("peer")
    }

    fn with_xff(value: &str) -> String {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().expect("header value"));
        client_ip(&headers, peer())
    }

    #[test]
    fn the_last_forwarded_hop_is_the_vouched_address() {
        // The front proxy APPENDS the peer it saw: earlier entries are
        // client-controlled, the last one is the proxy's own vouch.
        assert_eq!(with_xff("198.51.100.7, 10.0.0.5"), "10.0.0.5");
    }

    #[test]
    fn a_spoofed_prefix_cannot_pick_the_bucket() {
        assert_eq!(with_xff("1.2.3.4, 198.51.100.7, 10.0.0.5"), "10.0.0.5");
    }

    #[test]
    fn whitespace_around_the_last_hop_is_trimmed() {
        assert_eq!(with_xff("198.51.100.7 ,  10.0.0.5"), "10.0.0.5");
    }

    #[test]
    fn a_trailing_comma_falls_back_to_the_peer() {
        assert_eq!(with_xff("198.51.100.7,"), "127.0.0.1");
    }

    #[test]
    fn without_the_header_the_socket_peer_answers() {
        let headers = HeaderMap::new();
        assert_eq!(client_ip(&headers, peer()), "127.0.0.1");
    }
}
