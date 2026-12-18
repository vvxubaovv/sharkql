//! MCP capability surface and loopback Streamable-HTTP server.
//!
//! The built-in assistant and external MCP clients share [`McpTools`]. Tools
//! are read-only and operate on the active capture through `CaptureApi`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _, Result};
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::{json, Value};
use sharkql_api::services::{CAPTURES, SETTINGS};
use sharkql_api::{CaptureApi, Captures, FollowStream, Settings, StreamProtocol};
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

#[derive(Clone, Debug)]
pub enum UiCommand {
    SelectFrame(i64),
    ApplyFilter(String),
}

pub trait UiController: Send + Sync {
    fn send(&self, command: UiCommand);
}

#[derive(Clone)]
pub struct ChannelUiController {
    sender: async_channel::Sender<UiCommand>,
}

impl ChannelUiController {
    pub fn new(sender: async_channel::Sender<UiCommand>) -> Self {
        Self { sender }
    }
}

impl UiController for ChannelUiController {
    fn send(&self, command: UiCommand) {
        let _ = self.sender.try_send(command);
    }
}

#[derive(Clone)]
pub struct McpTools {
    capture: Arc<dyn CaptureApi>,
    ui: Arc<Mutex<Vec<Arc<dyn UiController>>>>,
}

impl McpTools {
    pub fn new(capture: Arc<dyn CaptureApi>) -> Self {
        Self {
            capture,
            ui: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn set_ui_controller(&self, controller: Arc<dyn UiController>) {
        self.ui.lock().push(controller);
    }

    fn send_ui(&self, command: UiCommand) -> Result<()> {
        let controllers = self.ui.lock().clone();
        if controllers.is_empty() {
            return Err(anyhow!("SharkQL UI is not connected"));
        }
        for controller in controllers {
            controller.send(command.clone());
        }
        Ok(())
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
                name: "list_windows",
                description:
                    "List all open capture tabs/windows. Each entry has an id, title, file path and active flag. Use switch_window to target another capture.",
                schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "switch_window",
                description:
                    "Switch the active capture tab/window by id. Subsequent MCP tools and the SharkQL UI target the selected capture.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer", "minimum": 1}
                    },
                    "required": ["id"],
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
                name: "conversation_list",
                description:
                    "List the busiest TCP or UDP conversations (stream id, endpoints, packets, bytes, retransmissions, resets). Use this before stream_follow.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "protocol": {"type": "string", "enum": ["tcp", "udp"], "default": "tcp"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}
                    },
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "problem_summary",
                description:
                    "Scan for common TCP/HTTP problems (retransmission, fast retransmission, out-of-order, RST, HTTP 4xx/5xx) and return counts plus sample frames. Use this first when asked what is wrong with a capture or stream.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "sample": {"type": "integer", "minimum": 0, "maximum": 10, "default": 3}
                    },
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "sql_query",
                description:
                    "Run a read-only SQL SELECT/WITH query over the `frames` table (DuckDB syntax). Use for custom aggregation and correlation; rows are capped.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "sql": {"type": "string", "description": "Read-only SELECT/WITH SQL, no semicolon"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50}
                    },
                    "required": ["sql"],
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "packet_locate",
                description:
                    "Select and display a frame in the SharkQL UI by frame number, ISO 8601 time, or time of day (HH:MM:SS). Returns the selected frame summary.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "frame_no": {"type": "integer", "minimum": 1},
                        "time": {"type": "string", "description": "ISO 8601 timestamp or time of day HH:MM:SS; the nearest frame on the capture date is selected"}
                    },
                    "additionalProperties": false
                }),
            },
            ToolDef {
                name: "apply_display_filter",
                description:
                    "Apply a Wireshark display filter to the SharkQL packet list and show the matching frames.",
                schema: json!({
                    "type": "object",
                    "properties": {
                        "filter": {"type": "string", "description": "Wireshark display filter, for example tcp.port == 443"}
                    },
                    "required": ["filter"],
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
        let started = Instant::now();
        let args_summary = args.to_string().chars().take(300).collect::<String>();
        log::info!("MCP tool `{name}` requested: {args_summary}");
        let tools = self.clone();
        let tool_name = name.to_string();
        let tool_args = args.clone();
        let (result_tx, result_rx) = mpsc::channel();
        if std::thread::Builder::new()
            .name(format!("mcp-{name}"))
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    tools.call_inner(&tool_name, &tool_args)
                }))
                .unwrap_or_else(|_| {
                    Err(anyhow!("internal panic while executing `{tool_name}`"))
                });
                let _ = result_tx.send(result);
            })
            .is_err()
        {
            return Ok(ToolOutput {
                text: "MCP worker could not be started".into(),
                is_error: true,
            });
        }

        // Fields supplied by an on-demand tshark pass may take arbitrarily
        // long on large captures; never turn a slow but successful dissection
        // into a tool timeout.
        let result = if matches!(name, "packet_query" | "filter_check") {
            match result_rx.recv() {
                Ok(Ok(text)) => Ok(text),
                Ok(Err(error)) => Err(error),
                Err(_) => Err(anyhow!("tool `{name}` stopped unexpectedly")),
            }
        } else {
            let timeout_secs = 12;
            match result_rx.recv_timeout(Duration::from_secs(timeout_secs)) {
                Ok(Ok(text)) => Ok(text),
                Ok(Err(error)) => Err(error),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    Err(anyhow!("tool `{name}` timed out after {timeout_secs}s"))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    Err(anyhow!("tool `{name}` stopped unexpectedly"))
                }
            }
        };
        let output = match result {
            Ok(text) => ToolOutput {
                text,
                is_error: false,
            },
            Err(error) => {
                let message = format!("{error:#}");
                log::warn!("MCP tool `{name}` failed: {message}");
                ToolOutput {
                    text: message,
                    is_error: true,
                }
            }
        };
        log::info!(
            "MCP tool `{name}` finished in {} ms (is_error={})",
            started.elapsed().as_millis(),
            output.is_error
        );
        Ok(output)
    }

    fn call_inner(&self, name: &str, args: &Value) -> Result<String> {
        if !args.is_object() {
            return Err(anyhow!(
                "arguments for `{name}` must be a JSON object, for example {{}}"
            ));
        }
        match name {
            "capture_info" => self.capture_info(),
            "list_windows" => self.list_windows(),
            "switch_window" => self.switch_window(args),
            "capture_stats" => self.capture_stats(),
            "conversation_list" => self.conversation_list(args),
            "problem_summary" => self.problem_summary(args),
            "sql_query" => self.sql_query(args),
            "packet_locate" => self.packet_locate(args),
            "apply_display_filter" => self.apply_display_filter(args),
            "packet_query" => self.packet_query(args),
            "packet_get" => self.packet_get(args),
            "stream_follow" => self.stream_follow(args),
            "filter_check" => self.filter_check(args),
            other => Err(anyhow!(
                "unknown tool `{other}`; available tools: capture_info, list_windows, switch_window, capture_stats, conversation_list, problem_summary, sql_query, packet_locate, apply_display_filter, packet_query, packet_get, stream_follow, filter_check"
            )),
        }
    }

    fn optional_string<'a>(
        &self,
        args: &'a Value,
        tool: &str,
        key: &str,
    ) -> Result<Option<&'a str>> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => Ok(Some(value)),
            Some(_) => Err(anyhow!("`{key}` for `{tool}` must be a string")),
        }
    }

    fn required_string<'a>(&self, args: &'a Value, tool: &str, key: &str) -> Result<&'a str> {
        self.optional_string(args, tool, key)?
            .ok_or_else(|| anyhow!("`{key}` is required for `{tool}`"))
    }

    fn optional_i64(&self, args: &Value, tool: &str, key: &str) -> Result<Option<i64>> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Number(number)) => number
                .as_i64()
                .map(Some)
                .ok_or_else(|| anyhow!("`{key}` for `{tool}` must be an integer")),
            Some(_) => Err(anyhow!("`{key}` for `{tool}` must be an integer")),
        }
    }

    fn required_i64(&self, args: &Value, tool: &str, key: &str) -> Result<i64> {
        self.optional_i64(args, tool, key)?
            .ok_or_else(|| anyhow!("`{key}` is required for `{tool}`"))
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

    fn list_windows(&self) -> Result<String> {
        let captures = self.capture.list_captures();
        let active = captures.iter().find(|capture| capture.active).map(|capture| capture.id);
        let windows = captures
            .into_iter()
            .map(|capture| {
                json!({
                    "id": capture.id,
                    "title": capture.title,
                    "path": capture.path,
                    "active": capture.active,
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "active": active,
            "windows": windows,
        }))?)
    }

    fn switch_window(&self, args: &Value) -> Result<String> {
        let id = self.required_i64(args, "switch_window", "id")?;
        if id <= 0 {
            return Err(anyhow!("`id` for `switch_window` must be positive"));
        }
        self.capture.switch_capture(id as u64)?;
        Ok(serde_json::to_string_pretty(&json!({
            "switched": true,
            "id": id,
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

    fn sql_query(&self, args: &Value) -> Result<String> {
        let sql = self.required_string(args, "sql_query", "sql")?.trim();
        if sql.is_empty() {
            return Err(anyhow!(
                "`sql` for `sql_query` must not be empty; example: SELECT frame_no, info FROM frames LIMIT 20"
            ));
        }
        let limit = self
            .optional_i64(args, "sql_query", "limit")?
            .unwrap_or(50);
        if !(1..=200).contains(&limit) {
            return Err(anyhow!(
                "`limit` for `sql_query` must be between 1 and 200 (got {limit})"
            ));
        }
        self.capture.sql_query(sql, limit as usize)
    }

    fn conversation_list(&self, args: &Value) -> Result<String> {
        let protocol_text = self
            .optional_string(args, "conversation_list", "protocol")?
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let protocol = match protocol_text.as_str() {
            "tcp" => StreamProtocol::Tcp,
            "udp" => StreamProtocol::Udp,
            other => {
                return Err(anyhow!(
                    "`protocol` for `conversation_list` must be `tcp` or `udp` (got `{other}`)"
                ))
            }
        };
        let limit = self
            .optional_i64(args, "conversation_list", "limit")?
            .unwrap_or(20);
        if !(1..=100).contains(&limit) {
            return Err(anyhow!(
                "`limit` for `conversation_list` must be between 1 and 100 (got {limit})"
            ));
        }
        let conversations = self.capture.conversations(protocol, limit as usize)?;
        let rows = conversations
            .iter()
            .map(|row| {
                json!({
                    "protocol": row.protocol,
                    "stream_id": row.stream_id,
                    "src": row.src,
                    "dst": row.dst,
                    "src_port": row.src_port,
                    "dst_port": row.dst_port,
                    "packets": row.packets,
                    "bytes": row.bytes,
                    "start_ts_ns": row.start_ts_ns,
                    "end_ts_ns": row.end_ts_ns,
                    "retransmissions": row.retransmissions,
                    "resets": row.resets,
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "protocol": protocol.label().to_ascii_lowercase(),
            "count": rows.len(),
            "conversations": rows,
        }))?)
    }

    fn problem_summary(&self, args: &Value) -> Result<String> {
        let sample = self
            .optional_i64(args, "problem_summary", "sample")?
            .unwrap_or(3);
        if !(0..=10).contains(&sample) {
            return Err(anyhow!(
                "`sample` for `problem_summary` must be between 0 and 10 (got {sample})"
            ));
        }
        let sample = sample as usize;
        let checks = [
            ("tcp_retransmission", "tcp.analysis.retransmission"),
            ("tcp_fast_retransmission", "tcp.analysis.fast_retransmission"),
            ("tcp_out_of_order", "tcp.analysis.out_of_order"),
            ("tcp_reset", "tcp.flags.reset == 1"),
            ("http_4xx_5xx", "http.response.code >= 400"),
        ];
        let mut results = Vec::new();
        for (name, filter) in checks {
            let query = self.capture.query(filter, 0, sample)?;
            let frames = query
                .rows
                .iter()
                .map(|row| {
                    json!({
                        "frame": row.frame_no,
                        "src": row.src,
                        "dst": row.dst,
                        "info": row.info.chars().take(300).collect::<String>(),
                    })
                })
                .collect::<Vec<_>>();
            results.push(json!({
                "check": name,
                "filter": filter,
                "frames": query.filtered,
                "samples": frames,
            }));
        }
        Ok(serde_json::to_string_pretty(&json!({
            "checks": results,
            "note": "Use conversation_list and stream_follow to inspect the busiest or affected flows.",
        }))?)
    }

    fn packet_locate(&self, args: &Value) -> Result<String> {
        let frame_arg = self.optional_i64(args, "packet_locate", "frame_no")?;
        let time_arg = self.optional_string(args, "packet_locate", "time")?;
        match (frame_arg, time_arg) {
            (Some(frame_no), None) => {
                if frame_no <= 0 {
                    return Err(anyhow!(
                        "`frame_no` for `packet_locate` must be a positive integer (got {frame_no})"
                    ));
                }
                self.locate_by_number(frame_no)
            }
            (None, Some(time)) => {
                let time = time.trim();
                if time.is_empty() {
                    return Err(anyhow!(
                        "`time` for `packet_locate` must not be empty; use HH:MM:SS or ISO 8601"
                    ));
                }
                let reference_ns = self
                    .capture
                    .query("", 0, 1)?
                    .rows
                    .first()
                    .map(|row| row.ts_epoch_ns)
                    .unwrap_or(0);
                let ts = parse_time_ns(time, reference_ns).ok_or_else(|| {
                    anyhow!(
                        "invalid time `{time}`; use HH:MM:SS, HH:MM:SS.mmm, or ISO 8601"
                    )
                })?;
                let frame_no = self
                    .capture
                    .nearest_frame(ts)?
                    .ok_or_else(|| anyhow!("capture contains no frames"))?;
                self.locate_by_number(frame_no)
            }
            (Some(_), Some(_)) => Err(anyhow!(
                "provide only one of `frame_no` or `time` for `packet_locate`"
            )),
            (None, None) => Err(anyhow!(
                "`frame_no` or `time` is required for `packet_locate`; examples: {{\"frame_no\": 5}} or {{\"time\": \"22:30:02\"}}"
            )),
        }
    }

    fn locate_by_number(&self, frame_no: i64) -> Result<String> {
        let result = self
            .capture
            .query(&format!("frame.number == {frame_no}"), 0, 1)?;
        let row = result
            .rows
            .first()
            .ok_or_else(|| anyhow!("frame {frame_no} does not exist"))?;
        self.send_ui(UiCommand::SelectFrame(frame_no))?;
        Ok(serde_json::to_string_pretty(&json!({
            "selected": true,
            "frame": frame_no,
            "src": row.src,
            "dst": row.dst,
            "protocol": row.top_protocol,
            "info": row.info,
        }))?)
    }

    fn apply_display_filter(&self, args: &Value) -> Result<String> {
        let filter = self
            .required_string(args, "apply_display_filter", "filter")?
            .trim();
        if filter.is_empty() {
            return Err(anyhow!(
                "`filter` for `apply_display_filter` must not be empty; clear the filter in the UI instead"
            ));
        }
        self.capture.filter_sql(filter)?;
        self.send_ui(UiCommand::ApplyFilter(filter.to_string()))?;
        Ok(serde_json::to_string_pretty(&json!({
            "applied": true,
            "filter": filter,
        }))?)
    }

    fn packet_query(&self, args: &Value) -> Result<String> {
        let filter = self
            .optional_string(args, "packet_query", "filter")?
            .unwrap_or("")
            .trim();
        let limit = self
            .optional_i64(args, "packet_query", "limit")?
            .unwrap_or(20);
        if !(1..=50).contains(&limit) {
            return Err(anyhow!(
                "`limit` for `packet_query` must be between 1 and 50 (got {limit})"
            ));
        }
        let offset = self
            .optional_i64(args, "packet_query", "offset")?
            .unwrap_or(0);
        if offset < 0 {
            return Err(anyhow!(
                "`offset` for `packet_query` must be zero or positive (got {offset})"
            ));
        }
        let limit = limit as usize;
        let offset = offset as usize;
        let result = self.capture.query(filter, offset, limit).map_err(|error| {
            let message = error.to_string();
            if message.contains("invalid time") {
                anyhow!(
                    "{message}. For a time of day (HH:MM:SS), use packet_locate instead of frame.time"
                )
            } else {
                error
            }
        })?;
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
                    "info": row.info.chars().take(500).collect::<String>(),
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
        let frame_no = self.required_i64(args, "packet_get", "frame_no")?;
        if frame_no <= 0 {
            return Err(anyhow!(
                "`frame_no` for `packet_get` must be a positive integer (got {frame_no})"
            ));
        }
        let max_fields = self
            .optional_i64(args, "packet_get", "max_fields")?
            .unwrap_or(80);
        if !(1..=300).contains(&max_fields) {
            return Err(anyhow!(
                "`max_fields` for `packet_get` must be between 1 and 300 (got {max_fields})"
            ));
        }
        let max_value_chars = self
            .optional_i64(args, "packet_get", "max_value_chars")?
            .unwrap_or(300);
        if !(20..=4000).contains(&max_value_chars) {
            return Err(anyhow!(
                "`max_value_chars` for `packet_get` must be between 20 and 4000 (got {max_value_chars})"
            ));
        }
        let max_fields = max_fields as usize;
        let max_value_chars = max_value_chars as usize;
        let detail = self.capture.detail(frame_no)?;
        let mut returned_fields = 0usize;
        let mut truncated = false;
        let mut layers = Vec::new();
        for layer in detail.layers.iter().take(20) {
            let mut fields = Vec::new();
            for field in &layer.fields {
                if returned_fields >= max_fields {
                    truncated = true;
                    break;
                }
                let mut value = field.value.clone();
                if value.chars().count() > max_value_chars {
                    value = value.chars().take(max_value_chars).collect();
                    value.push_str("…");
                    truncated = true;
                }
                fields.push(json!({
                    "name": field.name,
                    "label": field.label,
                    "value": value,
                }));
                returned_fields += 1;
            }
            if !fields.is_empty() {
                layers.push(json!({"name": layer.name, "fields": fields}));
            }
            if truncated {
                break;
            }
        }
        Ok(serde_json::to_string_pretty(&json!({
            "frame": frame_no,
            "returned_fields": returned_fields,
            "truncated": truncated,
            "layers": layers,
        }))?)
    }

    fn stream_follow(&self, args: &Value) -> Result<String> {
        let protocol_text = self
            .optional_string(args, "stream_follow", "protocol")?
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        let protocol = match protocol_text.as_str() {
            "udp" => StreamProtocol::Udp,
            "tcp" => StreamProtocol::Tcp,
            other => {
                return Err(anyhow!(
                    "`protocol` for `stream_follow` must be `tcp` or `udp` (got `{other}`)"
                ))
            }
        };
        let stream_id = self.required_i64(args, "stream_follow", "stream_id")?;
        if stream_id < 0 {
            return Err(anyhow!(
                "`stream_id` for `stream_follow` must be zero or positive (got {stream_id})"
            ));
        }
        let stream = self.capture.follow_stream(protocol, stream_id)?;
        Ok(stream_text(&stream))
    }

    fn filter_check(&self, args: &Value) -> Result<String> {
        let filter = self.required_string(args, "filter_check", "filter")?.trim();
        let result = self.capture.query(filter, 0, 1)?;
        Ok(serde_json::to_string_pretty(&json!({
            "ok": true,
            "filter": filter,
            "filtered": result.filtered,
            "elapsed_ms": result.elapsed_ms,
        }))?)
    }
}

const MAX_STREAM_TEXT_OUTPUT: usize = 50_000;

fn stream_text(stream: &FollowStream) -> String {
    let mut out = String::new();
    let mut truncated = false;
    if !stream.directions.is_empty() {
        for direction in &stream.directions {
            if out.len() >= MAX_STREAM_TEXT_OUTPUT {
                truncated = true;
                break;
            }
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
                let remaining = MAX_STREAM_TEXT_OUTPUT.saturating_sub(out.len());
                if remaining == 0 {
                    truncated = true;
                } else {
                    if !push_output(
                        &mut out,
                        &printable_limited(&direction.data[cursor..], remaining),
                        MAX_STREAM_TEXT_OUTPUT,
                    ) {
                        truncated = true;
                    }
                }
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
    } else {
        for chunk in &stream.chunks {
            if out.len() >= MAX_STREAM_TEXT_OUTPUT {
                truncated = true;
                break;
            }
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
            let remaining = MAX_STREAM_TEXT_OUTPUT.saturating_sub(out.len());
            if remaining == 0 {
                truncated = true;
            } else {
                if !push_output(
                    &mut out,
                    &printable_limited(&chunk.data, remaining),
                    MAX_STREAM_TEXT_OUTPUT,
                ) {
                    truncated = true;
                }
            }
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
    }
    if truncated || out.len() >= MAX_STREAM_TEXT_OUTPUT {
        out.push_str("\n... [truncated: use a narrower stream or filter]\n");
    }
    out
}

fn push_output(out: &mut String, text: &str, limit: usize) -> bool {
    for character in text.chars() {
        if out.len() + character.len_utf8() > limit {
            return false;
        }
        out.push(character);
    }
    true
}

fn printable_limited(data: &[u8], max_chars: usize) -> String {
    let max_bytes = max_chars.saturating_mul(4).min(data.len());
    let decoded = String::from_utf8_lossy(&data[..max_bytes])
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    decoded
        .chars()
        .take(max_chars)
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

struct RunningServer {
    server: Arc<Server>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningServer {
    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.server.unblock();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Owns the currently bound loopback MCP server so settings changes can
/// restart it on a different port without restarting the application.
pub struct McpServerController {
    runtime: McpRuntime,
    token: String,
    running: Mutex<Option<RunningServer>>,
}

impl McpServerController {
    fn new(runtime: McpRuntime, token: String) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            token,
            running: Mutex::new(None),
        })
    }

    pub fn reconfigure(&self, port: u16) -> Result<()> {
        let mut running = self.running.lock();
        if let Some(previous) = running.take() {
            previous.stop();
        }
        {
            let mut status = self.runtime.status.lock();
            status.port = port;
            status.running = false;
            status.error = None;
        }
        match spawn_server(self.token.clone(), self.runtime.clone(), port) {
            Ok(server) => {
                *running = Some(server);
                Ok(())
            }
            Err(error) => {
                self.runtime.status.lock().error = Some(error.to_string());
                Err(error)
            }
        }
    }
}

pub struct McpPlugin;

impl Plugin for McpPlugin {
    fn meta(&self) -> PluginMeta {
        PluginMeta::new("mcp", "MCP server")
            .description("Loopback Streamable HTTP MCP tools and token management")
    }

    fn inject(&self) -> &'static [sharkql_api::ServiceKey] {
        &[CAPTURES, SETTINGS]
    }

    fn apply(&self, ctx: KernelContext, _config: Value) -> Result<()> {
        let captures = ctx.require::<Captures>(CAPTURES)?;
        let tools = McpTools::new(captures.0.clone());
        let settings = ctx.require::<Settings>(SETTINGS)?;
        let port = std::env::var("SHARKQL_MCP_PORT")
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .unwrap_or_else(|| settings.mcp_port());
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
        let controller = McpServerController::new(runtime.clone(), token.clone());
        ctx.provide("mcp.server", controller.clone())?;

        if let Err(error) = controller.reconfigure(port) {
            log::error!("MCP server unavailable: {error}");
        }
        Ok(())
    }
}

fn spawn_server(token: String, runtime: McpRuntime, port: u16) -> Result<RunningServer> {
    let server = Arc::new(
        Server::http(("127.0.0.1", port))
            .map_err(|error| anyhow!("bind 127.0.0.1:{port}: {error}"))?,
    );
    {
        let mut status = runtime.status.lock();
        status.port = port;
        status.running = true;
        status.error = None;
    }
    log::info!("MCP listening on http://127.0.0.1:{port}/mcp");

    let stop = Arc::new(AtomicBool::new(false));
    let server_for_thread = server.clone();
    let stop_for_thread = stop.clone();
    let thread = std::thread::Builder::new()
        .name("sharkql-mcp".into())
        .spawn(move || {
            loop {
                match server_for_thread.recv() {
                    Ok(request) => {
                        if let Err(error) = handle_request(request, &token, &runtime) {
                            log::warn!("MCP request failed: {error}");
                        }
                    }
                    Err(error) => {
                        if !stop_for_thread.load(Ordering::SeqCst) {
                            log::warn!("MCP server receive failed: {error}");
                        }
                        break;
                    }
                }
            }
        })
        .context("spawn MCP server thread")?;
    Ok(RunningServer {
        server,
        stop,
        thread: Some(thread),
    })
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

fn parse_time_ns(text: &str, reference_ns: i64) -> Option<i64> {
    use chrono::{DateTime, Local, NaiveDateTime, NaiveTime, TimeZone};
    let text = text.trim();
    if let Ok(value) = DateTime::parse_from_rfc3339(text) {
        return value.timestamp_nanos_opt();
    }
    if let Ok(value) = DateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f%:z") {
        return value.timestamp_nanos_opt();
    }
    if let Ok(value) = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f") {
        return Local
            .from_local_datetime(&value)
            .single()
            .and_then(|value| value.timestamp_nanos_opt());
    }
    if let Ok(time) = NaiveTime::parse_from_str(text, "%H:%M:%S%.f") {
        let reference = if reference_ns != 0 {
            Local.timestamp_nanos(reference_ns)
        } else {
            Local::now()
        };
        let date_time = reference.date_naive().and_time(time);
        return Local
            .from_local_datetime(&date_time)
            .single()
            .and_then(|value| value.timestamp_nanos_opt());
    }
    None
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
