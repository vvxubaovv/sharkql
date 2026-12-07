//! Newline-delimited JSON-RPC bridge from MCP stdio clients to the running app.

use std::io::{self, BufRead, Write};

fn main() {
    let mut url = "http://127.0.0.1:8787/mcp".to_string();
    let mut token = std::env::var("SHARKQL_MCP_TOKEN").ok();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--url" => {
                if let Some(value) = args.next() {
                    url = value;
                }
            }
            "--token" => token = args.next(),
            _ => {}
        }
    }
    let token = token
        .or_else(|| sharkql_mcp::read_token().ok())
        .unwrap_or_default();
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let request_id = serde_json::from_str::<serde_json::Value>(&line)
            .ok()
            .and_then(|value| value.get("id").cloned());
        let response = ureq::post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("Authorization", format!("Bearer {token}"))
            .send(line.as_bytes());
        match response {
            Ok(mut response) => match response.body_mut().read_to_string() {
                Ok(body) if !body.trim().is_empty() => {
                    let _ = writeln!(stdout, "{body}");
                    let _ = stdout.flush();
                }
                _ => {}
            },
            Err(error) => {
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": request_id.unwrap_or(serde_json::Value::Null),
                    "error": {"code": -32603, "message": error.to_string()}
                });
                let _ = writeln!(stdout, "{body}");
                let _ = stdout.flush();
            }
        }
    }
}
