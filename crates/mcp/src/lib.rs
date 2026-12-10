//! MCP capability surface and loopback Streamable-HTTP server.
//!
//! The built-in assistant and external MCP clients share [`McpTools`]. Tools
//! are read-only and operate on the active capture through `CaptureApi`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context as _, Result};
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::{json, Value};
use sharkql_api::services::CAPTURES;
use sharkql_api::{CaptureApi, Captures, FollowStream, StreamProtocol};
use sharkql_kernel::{Context as KernelContext, Plugin, PluginMeta};
use tiny_http::{Header, Response, Server, StatusCode};

pub const DEFAULT_PORT: u16 = 8787;

#[derive(Clone, Debug)]
pub struct ToolOutput {
    pub text: String,
    pub is_error: bool,
}

#[derive(Clone, Debug)]
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: Value,
}

#[derive(Clone)]
pub struct McpTools {
    capture: Arc<dyn CaptureApi>,
}

impl McpTools {
    pub fn new(capture: Arc<dyn CaptureApi>) -> Self {
        Self { capture }
    }

    pub fn definitions(&self) -> Vec<ToolDef> {
        vec![
            ToolDef {
                name: "capture_info",
                description: "Return the active capture path and frame count.",
                schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "capture_stats",
                description:
                    "Return the active capture's frame/byte totals and protocol distribution. Prefer this for statistics instead of paging through packets.",
                schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "packet_query",
                description:
                    "Query packets with a Wireshark display filter. Returns at most 50 rows.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "filter": {"type": "string", "description": "Display filter; empty means all packets"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20},
                        "offset": {"type": "integer", "minimum": 0, "default": 0}
                    },
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "packet_get",
                description: "Return the protocol field tree for one frame.",
                schema: json!({
                    "type": "object",
                    "properties": {"frame_no": {"type": "integer", "minimum": 1}},
                    "required": ["frame_no"],
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "stream_follow",
                description: "Reassemble and return a TCP or UDP stream.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "protocol": {"type": "string", "enum": ["tcp", "udp"]},
                        "stream_id": {"type": "integer", "minimum": 0}
                    },
                    "required": ["protocol", "stream_id"],
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "filter_check",
                description: "Validate a display filter against the active capture.",
                schema: json!({
                    "type": "object",
                    "properties": {"filter": {"type": "string"}},
                    "required": ["filter"],
                    "additionalProperties": false
                }),
            },
        ]
    }

    pub fn call(&self, name: &str, args: &Value) -> Result<ToolOutput> {
        let result = match name {
            "capture_info" => self.capture_info(),
            "capture_stats" => self.capture_stats(),
            "packet_query" => self.packet_query(args),
            "packet_get" => self.packet_get(args),
            "stream_follow" => self.stream_follow(args),
            "filter_check" => self.filter_check(args),
            other => Err(anyhow!("unknown tool `{other}`")),
        };
        match result {
            Ok(text) => Ok(ToolOutput {
                text,
                is_error: false,
            }),
            Err(error) => Ok(ToolOutput {
                text: error.to_string(),
                is_error: true,
            }),
        }
    }

    fn capture_info(&self) -> Result<String> {
        // Never block the assistant on the DuckDB writer lock during an
        // import. The UI already reports importing progress separately.
        let importing = self.capture.is_importing();
        let count = if importing {
            None
        } else {
            Some(self.capture.frame_count()?)
        };
        Ok(serde_json::to_string_pretty(&json!({
            "path": self.capture.current_path().map(|path| path.display().to_string()),
            "frames": count,
            "importing": importing,
        }))?)
    }

    fn capture_stats(&self) -> Result<String> {
        if self.capture.is_importing() {
            return Err(anyhow!(
                "capture is still importing; statistics will be available when it finishes"
            ));
        }
        let stats = self.capture.stats()?;
        let protocols = stats
            .protocols
            .iter()
            .map(|item| {
                json!({
                    "protocol": item.protocol,
                    "frames": item.frames,
                    "bytes": item.bytes,
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "frames": stats.frames,
            "bytes": stats.bytes,
            "protocols": protocols,
        }))?)
    }

    fn packet_query(&self, args: &Value) -> Result<String> {
        let filter = args
            .get("filter")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(20)
            .clamp(1, 50) as usize;
        let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let result = self.capture.query(filter, offset, limit)?;
        let rows = result
            .rows
            .iter()
            .map(|row| {
                json!({
                    "frame": row.frame_no,
                    "time_epoch_ns": row.ts_epoch_ns,
                    "src": row.src,
                    "dst": row.dst,
                    "protocol": row.top_protocol,
                    "length": row.frame_len,
                    "info": row.info,
                    "tcp_stream": row.tcp_stream,
                    "udp_stream": row.udp_stream,
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "rows": rows,
            "total": result.total,
            "filtered": result.filtered,
            "elapsed_ms": result.elapsed_ms,
        }))?)
    }

    fn packet_get(&self, args: &Value) -> Result<String> {
        let frame_no = args
            .get("frame_no")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("frame_no is required"))?;
        let detail = self.capture.detail(frame_no)?;
        let layers = detail
            .layers
            .iter()
            .map(|layer| {
                let fields = layer
                    .fields
                    .iter()
                    .take(200)
                    .map(|field| {
                        json!({
                            "name": field.name,
                            "label": field.label,
                            "value": field.value,
                        })
                    })
                    .collect::<Vec<_>>();
                json!({"name": layer.name, "fields": fields})
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "frame": frame_no,
            "layers": layers,
        }))?)
    }

    fn stream_follow(&self, args: &Value) -> Result<String> {
        let protocol = match args
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase()
            .as_str()
        {
            "udp" => StreamProtocol::Udp,
            "tcp" => StreamProtocol::Tcp,
            other => return Err(anyhow!("unsupported protocol `{other}`")),
        };
        let stream_id = args
            .get("stream_id")
            .and_then(Value::as_i64)
            .ok_or_else(|| anyhow!("stream_id is required"))?;
        let stream = self.capture.follow_stream(protocol, stream_id)?;
        Ok(stream_text(&stream))
    }

    fn filter_check(&self, args: &Value) -> Result<String> {
        let filter = args
            .get("filter")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("filter is required"))?;
        let result = self.capture.query(filter, 0, 1)?;
        Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "filter": filter,
            "filtered": result.filtered,
            "elapsed_ms": result.elapsed_ms,
        }))?)
    }
}

fn stream_text(stream: &FollowStream) -> String {
    let mut out = String::new();
    if !stream.directions.is_empty() {
        for direction in &stream.directions {
            let heading = if direction.from_client {
                "Client -> Server"
            } else {
                "Server -> Client"
            };
            out.push_str(&format!(
                "=== {heading} | reassembled {} bytes | {} segments | frames {} ===\n",
                direction.data.len(),
                direction.segments,
                direction
                    .frames
                    .iter()
                    .take(12)
                    .map(i64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            let mut cursor = 0;
            for &(gap_start, gap_len) in &direction.gaps {
                if gap_start > cursor {
                    out.push_str(&printable(
                        &direction.data[cursor..gap_start.min(direction.data.len())],
                    ));
                }
                out.push_str(&format!("\n[gap {gap_len} bytes]\n"));
                cursor = gap_start.saturating_add(gap_len);
            }
            if cursor < direction.data.len() {
                out.push_str(&printable(&direction.data[cursor..]));
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
    } else {
        for chunk in &stream.chunks {
            let heading = if chunk.from_client {
                "Client -> Server"
            } else {
                "Server -> Client"
            };
            out.push_str(&format!(
                "=== {heading} | frame {} | {} bytes ===\n",
                chunk.frame_no,
                chunk.data.len()
            ));
            out.push_str(&printable(&chunk.data));
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
    }
    if out.len() > 50_000 {
        out = out.chars().take(50_000).collect();
        out.push_str("\n... [truncated]\n");
    }
    out
}

fn printable(data: &[u8]) -> String {
    let decoded = String::from_utf8_lossy(data)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    decoded
        .chars()
        .map(|character| {
            if character == '\n' || character == '\t' {
                character
            } else if character.is_control() {
                '.'
            } else {
                character
            }
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct McpStatus {
    pub port: u16,
    pub token: String,
    pub token_file: PathBuf,
    pub running: bool,
    pub error: Option<String>,
}

impl McpStatus {
    fn new(port: u16, token: String, token_file: PathBuf) -> Self {
        Self {
            port,
            token,
            token_file,
            running: false,
            error: None,
        }
    }
}

#[derive(Clone)]
pub struct McpRuntime {
    pub tools: McpTools,
    pub status: Arc<Mutex<McpStatus>>,
}

pub struct McpPlugin;

impl Plugin for McpPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("mcp", "MCP server")
            .description("Loopback Streamable HTTP MCP tools and token management")
    }

    fn inject(&self) -> &'static [sharkql_api::ServiceKey] {
        &[CAPTURES]
    }

    fn apply(&self, ctx: KernelContext, _config: Value) -> Result<()> {
        let captures = ctx.require::<Captures>(CAPTURES)?;
        let tools = McpTools::new(captures.0.clone());
        let port = std::env::var("SHARKQL_MCP_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or(DEFAULT_PORT);
        let token_path = token_path();
        let token = load_or_create_token(&token_path).unwrap_or_else(|_| random_token());
        let status = Arc::new(Mutex::new(McpStatus::new(port, token.clone(), token_path)));
        let runtime = McpRuntime {
            tools: tools.clone(),
            status: status.clone(),
        };

        ctx.provide("mcp.runtime", runtime.clone())?;
        ctx.provide("mcp.tools", tools)?;
        ctx.provide("mcp.status", status.clone())?;

        if let Err(error) = start_server(token, runtime, status.clone()) {
            status.lock().error = Some(error.to_string());
            log::error!("MCP server unavailable: {error}");
        }
        Ok(())
    }
}

fn start_server(token: String, runtime: McpRuntime, status: Arc<Mutex<McpStatus>>) -> Result<()> {
    let port = status.lock().port;
    let server = Server::http(("127.0.0.1", port))
        .map_err(|error| anyhow!("bind 127.0.0.1:{port}: {error}"))?;
    {
        let mut status = status.lock();
        status.running = true;
        status.error = None;
    }
    log::info!("MCP listening on http://127.0.0.1:{port}/mcp");

    std::thread::Builder::new()
        .name("sharkql-mcp".into())
        .spawn(move || {
            for request in server.incoming_requests() {
                if let Err(error) = handle_request(request, &token, &runtime) {
                    log::warn!("MCP request failed: {error}");
                }
            }
        })
        .context("spawn MCP server thread")?;
    Ok(())
}

fn handle_request(
    mut request: tiny_http::Request,
    token: &str,
    runtime: &McpRuntime,
) -> Result<()> {
    if request.url() != "/mcp" && request.url() != "/mcp/" {
        respond(request, 404, "application/json", r#"{"error":"not found"}"#)?;
        return Ok(());
    }
    if request.method() != &tiny_http::Method::Post {
        respond(
            request,
            405,
            "application/json",
            r#"{"error":"method not allowed"}"#,
        )?;
        return Ok(());
    }
    if !authorized(&request, token) {
        respond(
            request,
            401,
            "application/json",
            r#"{"error":"unauthorized"}"#,
        )?;
        return Ok(());
    }

    let mut body = String::new();
    request
        .as_reader()
        .read_to_string(&mut body)
        .context("read MCP request body")?;
    if body.len() > 4 * 1024 * 1024 {
        respond(
            request,
            413,
            "application/json",
            r#"{"error":"request too large"}"#,
        )?;
        return Ok(());
    }

    let request_json: Value = match serde_json::from_str(&body) {
        Ok(value) => value,
        Err(_) => {
            respond(
                request,
                200,
                "application/json",
                &serde_json::to_string(&json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {"code": -32700, "message": "parse error"}
                }))?,
            )?;
            return Ok(());
        }
    };

    let response = dispatch(&request_json, runtime);
    match response {
        Some(response) => respond(
            request,
            200,
            "application/json",
            &serde_json::to_string(&response)?,
        )?,
        None => respond(request, 202, "application/json", "")?,
    }
    Ok(())
}

fn authorized(request: &tiny_http::Request, token: &str) -> bool {
    request.headers().iter().any(|header| {
        header.field.equiv("Authorization") && header.value.as_str() == format!("Bearer {token}")
    })
}

fn dispatch(request: &Value, runtime: &McpRuntime) -> Option<Value> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "SharkQL", "version": "0.1.0"}
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": runtime.tools.definitions().iter().map(|tool| json!({
                "name": tool.name,
                "description": tool.description,
                "inputSchema": tool.schema,
                "annotations": {"readOnlyHint": true}
            })).collect::<Vec<_>>()
        })),
        "tools/call" => {
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match runtime.tools.call(name, &arguments) {
                Ok(output) => Ok(json!({
                    "content": [{"type": "text", "text": output.text}],
                    "isError": output.is_error
                })),
                Err(error) => Err((-32603, error.to_string())),
            }
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };

    match result {
        Ok(result) => Some(json!({"jsonrpc": "2.0", "id": id, "result": result})),
        Err((code, message)) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": code, "message": message}
        })),
    }
}

fn respond(request: tiny_http::Request, status: u16, content_type: &str, body: &str) -> Result<()> {
    let content_type = Header::from_bytes("Content-Type", content_type)
        .map_err(|_| anyhow!("invalid content-type"))?;
    let session =
        Header::from_bytes("Mcp-Session-Id", "sharkql-local").map_err(|_| anyhow!("header"))?;
    let response = Response::from_string(body)
        .with_status_code(StatusCode(status))
        .with_header(content_type)
        .with_header(session);
    request.respond(response)?;
    Ok(())
}

pub fn token_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("SharkQL")
}

pub fn token_path() -> PathBuf {
    token_dir().join("mcp-token")
}

pub fn read_token() -> Result<String> {
    let path = token_path();
    std::fs::read_to_string(&path)
        .map(|value| value.trim().to_string())
        .with_context(|| format!("read MCP token {}", path.display()))
}

fn load_or_create_token(path: &Path) -> Result<String> {
    if let Ok(token) = std::fs::read_to_string(path) {
        let token = token.trim().to_string();
        if !token.is_empty() {
            return Ok(token);
        }
    }
    let token = random_token();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format!("{token}\n"))?;
    Ok(token)
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sharkql_api::{FollowChunk, FollowStream};

    #[test]
    fn truncates_stream_text_at_utf8_boundary() {
        let stream = FollowStream {
            protocol: StreamProtocol::Tcp,
            client: "a".into(),
            server: "b".into(),
            chunks: vec![FollowChunk {
                frame_no: 1,
                from_client: true,
                data: "流".repeat(30_000).into_bytes(),
            }],
            ..FollowStream::default()
        };
        let text = stream_text(&stream);
        assert!(text.contains("[truncated]"));
        assert!(text.is_char_boundary(text.len()));
    }
}
