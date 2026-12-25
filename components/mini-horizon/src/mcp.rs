//! Native Mini Horizon V2 MCP (Model Context Protocol) JSON-RPC 2.0 server.
//!
//! Exposes enrolled applications' registered Actions as MCP tools over
//! `stdio` or local HTTP (`POST /mcp`), strictly gated by Mini Horizon V2's
//! authentication, capability/grant checks, Work Modules, and Zero Workload.
//! Never bypasses Mini Horizon authorization and can be toggled on/off globally
//! or per application.

use crate::app_install::load_seed_file;
use crate::host_runtime::ActionSummary;
use crate::ipc_client::{IpcClient, empty_request};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
pub const ADMIN_CLIENT_ID: &str = "mini-horizon.admin";
pub const ADMIN_PUBLISHER_ID: &str = "mini-horizon.runtime";

static NEXT_IDEMPOTENCY: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct McpConfig {
    pub enabled: bool,
    pub socket: PathBuf,
    pub tenant: String,
    pub seed_file: PathBuf,
    pub apps_dir: PathBuf,
    pub app_filter: Option<String>,
    pub publisher: Option<String>,
    pub app_seed_file: Option<PathBuf>,
    pub bearer_token: Option<String>,
}

pub fn parse_enabled_flag(raw: &str) -> bool {
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off" | "disabled"
    )
}

pub fn tool_name_for(app: &str, action: &str) -> String {
    format!("{app}__{action}")
}

pub fn parse_tool_name(name: &str) -> Option<(&str, &str)> {
    let (app, action) = name.split_once("__")?;
    if app.is_empty() || action.is_empty() {
        return None;
    }
    Some((app, action))
}

pub fn handle_jsonrpc(config: &McpConfig, line: &str) -> Option<Value> {
    let req: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
            ));
        }
    };

    let id = req.get("id").cloned();
    let method = match req.get("method").and_then(Value::as_str) {
        Some(method) => method,
        None => {
            return id
                .map(|req_id| jsonrpc_error(req_id, -32600, "invalid request: missing method"));
        }
    };

    // Notifications (no id) do not receive a JSON-RPC response.
    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);

    if !config.enabled {
        return Some(jsonrpc_error(
            req_id,
            -32001,
            "MCP server is disabled (set ZERO_HORIZON_MCP_ENABLED=true or run 'zero-horizon mcp enable')",
        ));
    }

    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    match method {
        "initialize" => Some(jsonrpc_ok(
            req_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "zero-horizon-mini-horizon-v2",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => match fetch_mcp_actions(config) {
            Ok(actions) => {
                let tools: Vec<Value> = actions
                    .into_iter()
                    .map(|action| {
                        let name = tool_name_for(&action.app, &action.action);
                        let desc = format!(
                            "Zero Horizon action {} on app {} (capability: {}, operation: {})",
                            action.action, action.app, action.capability, action.operation
                        );
                        json!({
                            "name": name,
                            "description": desc,
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "input": {
                                        "type": "string",
                                        "description": "Action input payload"
                                    },
                                    "idempotency_key": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "description": "Optional non-zero idempotency key"
                                    }
                                },
                                "additionalProperties": true
                            }
                        })
                    })
                    .collect();
                Some(jsonrpc_ok(req_id, json!({ "tools": tools })))
            }
            Err(message) => Some(jsonrpc_error(req_id, -32002, &message)),
        },
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "invalid params: missing tool name",
                ));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_mcp_tool(config, name, &arguments) {
                Ok(text) => Some(jsonrpc_ok(
                    req_id,
                    json!({
                        "content": [
                            { "type": "text", "text": text }
                        ],
                        "isError": false
                    }),
                )),
                Err(message) => Some(jsonrpc_ok(
                    req_id,
                    json!({
                        "content": [
                            { "type": "text", "text": format!("error: {message}") }
                        ],
                        "isError": true
                    }),
                )),
            }
        }
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

pub fn serve_stdio(config: &McpConfig) -> std::io::Result<()> {
    if !config.enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP server is disabled",
        ));
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line_res in stdin.lock().lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(response) = handle_jsonrpc(config, trimmed) {
            let encoded = serde_json::to_string(&response)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            writeln!(out, "{encoded}")?;
            out.flush()?;
        }
    }
    Ok(())
}

pub fn serve_http(config: &McpConfig, bind_addr: &str) -> std::io::Result<()> {
    if !config.enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP server is disabled",
        ));
    }
    let listener = TcpListener::bind(bind_addr)?;
    serve_http_listener(config, listener)
}

pub fn serve_http_listener(config: &McpConfig, listener: TcpListener) -> std::io::Result<()> {
    if !config.enabled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "MCP server is disabled",
        ));
    }
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let cfg = config.clone();
        std::thread::spawn(move || {
            let _ = handle_http_connection(&cfg, stream);
        });
    }
    Ok(())
}

fn handle_http_connection(config: &McpConfig, mut stream: TcpStream) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    let mut auth_header: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim();
            if lower == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if lower == "authorization" {
                auth_header = Some(val.to_owned());
            }
        }
    }

    if let Some(expected_token) = &config.bearer_token {
        let provided = auth_header
            .as_deref()
            .and_then(|h| {
                h.strip_prefix("Bearer ")
                    .or_else(|| h.strip_prefix("bearer "))
            })
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected_token.as_bytes()) {
            return write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                r#"{"error":"unauthorized"}"#,
            );
        }
    }

    if method == "GET" && path == "/health" {
        let body = json!({
            "ok": true,
            "mcp_enabled": config.enabled,
            "protocolVersion": MCP_PROTOCOL_VERSION
        })
        .to_string();
        return write_http_response(&mut stream, 200, "OK", &body);
    }

    if method != "POST" || (path != "/mcp" && path != "/") {
        return write_http_response(&mut stream, 404, "Not Found", r#"{"error":"not_found"}"#);
    }

    if content_length > 256 * 1024 {
        return write_http_response(
            &mut stream,
            413,
            "Payload Too Large",
            r#"{"error":"payload_too_large"}"#,
        );
    }

    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;
    let body_text = match String::from_utf8(body) {
        Ok(text) => text,
        Err(_) => {
            return write_http_response(
                &mut stream,
                400,
                "Bad Request",
                r#"{"error":"invalid_utf8"}"#,
            );
        }
    };

    match handle_jsonrpc(config, body_text.trim()) {
        Some(resp) => write_http_response(&mut stream, 200, "OK", &resp.to_string()),
        None => write_http_response(&mut stream, 202, "Accepted", ""),
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn fetch_mcp_actions(config: &McpConfig) -> Result<Vec<ActionSummary>, String> {
    let mut client =
        if let (Some(app), Some(app_seed_path)) = (&config.app_filter, &config.app_seed_file) {
            let seed = load_seed_file(app_seed_path).map_err(|e| e.to_string())?;
            let publisher = config.publisher.as_deref().unwrap_or(ADMIN_PUBLISHER_ID);
            IpcClient::connect(&config.socket, seed, &config.tenant, app, publisher)
                .map_err(|e| format!("runtime ipc connect failed: {e}"))?
        } else {
            let seed = load_seed_file(&config.seed_file).map_err(|e| e.to_string())?;
            IpcClient::connect(
                &config.socket,
                seed,
                &config.tenant,
                ADMIN_CLIENT_ID,
                ADMIN_PUBLISHER_ID,
            )
            .map_err(|e| format!("runtime ipc admin connect failed: {e}"))?
        };

    let mut req = empty_request("list_actions");
    if let Some(app) = &config.app_filter {
        req.input = app.clone();
    }
    let resp = client
        .call(req)
        .map_err(|e| format!("list_actions ipc failed: {e}"))?;
    if !resp.ok {
        return Err(format!("list_actions denied: {}", resp.error));
    }
    let actions: Vec<ActionSummary> = serde_json::from_str(&resp.body)
        .map_err(|e| format!("invalid list_actions payload: {e}"))?;
    Ok(actions
        .into_iter()
        .filter(|a| a.mcp_enabled)
        .filter(|a| {
            config
                .app_filter
                .as_deref()
                .is_none_or(|filter| a.app == filter)
        })
        .collect())
}

fn call_mcp_tool(config: &McpConfig, tool_name: &str, arguments: &Value) -> Result<String, String> {
    let (app_id, action_id) =
        parse_tool_name(tool_name).ok_or_else(|| format!("unknown tool: {tool_name}"))?;
    if let Some(filter) = &config.app_filter {
        if filter != app_id {
            return Err(format!("tool {tool_name} is outside app scope {filter}"));
        }
    }

    let actions = fetch_mcp_actions(config)?;
    let target = actions
        .into_iter()
        .find(|a| a.app == app_id && a.action == action_id)
        .ok_or_else(|| format!("tool not found or MCP disabled for app: {tool_name}"))?;

    let app_seed_path = if let Some(explicit) = &config.app_seed_file {
        explicit.clone()
    } else {
        config.apps_dir.join(format!("{}.seed", target.app))
    };
    let app_seed = load_seed_file(&app_seed_path)
        .map_err(|e| format!("app identity key unavailable for {}: {e}", target.app))?;

    let mut client = IpcClient::connect(
        &config.socket,
        app_seed,
        &target.tenant,
        &target.app,
        &target.publisher,
    )
    .map_err(|e| format!("app handshake failed for {}: {e}", target.app))?;

    let idempotency_key = arguments
        .get("idempotency_key")
        .and_then(Value::as_u64)
        .filter(|k| *k > 0)
        .unwrap_or_else(next_idempotency_key);
    let input = match arguments.get("input") {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => arguments.to_string(),
    };

    let mut req = empty_request("invoke");
    req.action = target.action.clone();
    req.capability = target.capability.clone();
    req.operation = target.operation.clone();
    req.module = target.module.clone().unwrap_or_default();
    req.idempotency_key = idempotency_key;
    req.input = input;

    let resp = client
        .call(req)
        .map_err(|e| format!("invoke ipc failed: {e}"))?;
    if !resp.ok {
        return Err(format!("mini-horizon denied {}: {}", tool_name, resp.error));
    }

    Ok(json!({
        "ok": true,
        "app": target.app,
        "action": target.action,
        "task_id": resp.task_id,
        "result": resp.result,
        "events": resp.events
    })
    .to_string())
}

fn next_idempotency_key() -> u64 {
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(1);
    let seq = NEXT_IDEMPOTENCY.fetch_add(1, Ordering::Relaxed);
    base.wrapping_mul(1000).wrapping_add(seq).max(1)
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
