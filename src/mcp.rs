use crate::compiler::run_build;
use crate::json::{escape_json_str, parse_json, JsonValue};
use crate::state::SharedState;
use std::io::{self, BufRead, Read, Write};

const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

/// Runs the Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
/// so Antigravity can query compiler status, diagnostics, and trigger builds.
pub fn run_mcp_stdio(state: SharedState, dashboard_url: String, custom_cmd: Option<String>) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();

    loop {
        let mut buf = Vec::new();
        let Ok(n) = reader
            .by_ref()
            .take((MAX_MCP_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
        else {
            break;
        };
        if n == 0 {
            break;
        }
        if buf.len() > MAX_MCP_LINE_BYTES {
            // Drain remainder of oversized line so framing recovers cleanly
            let mut discard = [0u8; 4096];
            while !buf.ends_with(b"\n") {
                match reader.read(&mut discard) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        if discard[..k].contains(&b'\n') {
                            break;
                        }
                    }
                }
            }
            continue;
        }
        let Ok(line) = String::from_utf8(buf) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = parse_json(trimmed) else {
            continue;
        };
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = req.get("id").cloned();

        // Notifications have no id
        let Some(id_val) = id else {
            continue;
        };

        let response = match method {
            "initialize" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"agv-viz\",\"version\":\"0.1.0\"}}}}}}",
                id_val.to_json_string()
            ),
            "tools/list" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{},{},{},{}]}}}}",
                id_val.to_json_string(),
                tool_def(
                    "get_project_status",
                    "Get current project type, build status, error/warning counts, and live visualizer URL.",
                    "{\"type\":\"object\",\"properties\":{}}"
                ),
                tool_def(
                    "run_compiler",
                    "Run the project compiler (cargo/tsc/npm or custom command) and return structured diagnostics.",
                    "{\"type\":\"object\",\"properties\":{\"cmd\":{\"type\":\"string\",\"description\":\"Optional custom compiler command\"}}}"
                ),
                tool_def(
                    "get_diagnostics",
                    "Get parsed compiler errors and warnings with file paths, lines, and snippets.",
                    "{\"type\":\"object\",\"properties\":{}}"
                ),
                tool_def(
                    "get_build_logs",
                    "Get recent raw compiler stdout/stderr logs.",
                    "{\"type\":\"object\",\"properties\":{}}"
                )
            ),
            "tools/call" => {
                let params = req.get("params");
                let tool_name = params
                    .and_then(|p| p.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("");
                let args = params.and_then(|p| p.get("arguments"));
                let text = handle_tool_call(tool_name, args, &state, &dashboard_url, custom_cmd.as_deref());
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id_val.to_json_string(),
                    escape_json_str(&text)
                )
            }
            _ => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":{}}}}}",
                id_val.to_json_string(),
                escape_json_str(&format!("Method not found: {}", method))
            ),
        };

        let _ = writeln!(out, "{}", response);
        let _ = out.flush();
    }
}

fn tool_def(name: &str, desc: &str, schema: &str) -> String {
    format!(
        "{{\"name\":{},\"description\":{},\"inputSchema\":{}}}",
        escape_json_str(name),
        escape_json_str(desc),
        schema
    )
}

fn handle_tool_call(
    name: &str,
    args: Option<&JsonValue>,
    state: &SharedState,
    dashboard_url: &str,
    default_cmd: Option<&str>,
) -> String {
    match name {
        "get_project_status" => {
            let st = state.lock().unwrap();
            format!(
                "{{\"project_name\":{},\"project_kind\":{},\"status\":{},\"error_count\":{},\"warning_count\":{},\"build_count\":{},\"last_duration_ms\":{},\"dashboard_url\":{},\"preview_url\":{}}}",
                escape_json_str(&st.project_name),
                escape_json_str(st.project_kind.label()),
                escape_json_str(st.status.as_str()),
                st.error_count(),
                st.warning_count(),
                st.build_count,
                st.last_duration_ms,
                escape_json_str(dashboard_url),
                match &st.preview_url {
                    Some(u) => escape_json_str(u),
                    None => "null".to_string(),
                }
            )
        }
        "run_compiler" => {
            let override_cmd = args
                .and_then(|a| a.get("cmd"))
                .and_then(|c| c.as_str())
                .or(default_cmd);
            if let Some(c) = override_cmd {
                if let Err(msg) = crate::security::is_safe_mcp_command(c) {
                    return format!("{{\"error\":{}}}", escape_json_str(msg));
                }
            }
            run_build(state, override_cmd);
            let st = state.lock().unwrap();
            st.to_json()
        }
        "get_diagnostics" => {
            let st = state.lock().unwrap();
            let diags: Vec<String> = st.diagnostics.iter().map(|d| d.to_json()).collect();
            format!(
                "{{\"status\":{},\"error_count\":{},\"warning_count\":{},\"diagnostics\":[{}]}}",
                escape_json_str(st.status.as_str()),
                st.error_count(),
                st.warning_count(),
                diags.join(",")
            )
        }
        "get_build_logs" => {
            let st = state.lock().unwrap();
            st.logs.join("\n")
        }
        _ => format!("Unknown tool: {}", name),
    }
}
