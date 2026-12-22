use crate::compiler::run_build;
use crate::json::escape_json_str;
use crate::security::{
    is_allowed_host_header, is_safe_loopback_target, safe_resolve_under_root, SecurityContext,
};
use crate::state::SharedState;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const INDEX_HTML_TEMPLATE: &str = include_str!("ui/index.html");

/// Starts the hardened native Rust HTTP + Reverse Proxy server on `host:port`.
/// All `/__agv/*` control endpoints require HMAC-SHA256 request authentication with anti-replay
/// nonces and return AES-256-GCM encrypted JSON envelopes.
pub fn start_server(
    host: &str,
    port: u16,
    state: SharedState,
    sec: Arc<SecurityContext>,
    custom_cmd: Option<String>,
) -> std::io::Result<()> {
    let addr = format!("{}:{}", host, port);
    let listener = TcpListener::bind(&addr)?;
    eprintln!(
        "agv-viz secure live dashboard listening on http://{} [AES-256-GCM + HMAC-SHA256]",
        addr
    );

    for stream in listener.incoming().flatten() {
        let st = state.clone();
        let sc = sec.clone();
        let cmd = custom_cmd.clone();
        std::thread::spawn(move || {
            let _ = handle_connection(stream, port, st, sc, cmd);
        });
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    state: SharedState,
    sec: Arc<SecurityContext>,
    custom_cmd: Option<String>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;

    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if headers.len() >= 100 {
            return write_secure_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "application/json",
                "{\"error\":\"Too many headers\"}",
                false,
                false,
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }

    // DNS Rebinding Protection
    if !is_allowed_host_header(&headers, port) {
        return write_secure_response(
            &mut stream,
            "403 Forbidden",
            "application/json",
            "{\"error\":\"Forbidden Host header\"}",
            false,
            false,
        );
    }

    let mut body = vec![0u8; content_length.min(10 * 1024 * 1024)];
    if !body.is_empty() {
        reader.read_exact(&mut body)?;
    }

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let raw_uri = parts[1];
    let path = raw_uri.split('?').next().unwrap_or("/");

    // 1. Dashboard UI & Minimal Health Probe
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let rendered = INDEX_HTML_TEMPLATE
                .replace("__AGV_ENC_KEY_HEX__", &sec.enc_key_hex())
                .replace("__AGV_MAC_KEY_HEX__", &sec.mac_key_hex());
            return write_secure_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &rendered,
                false,
                true,
            );
        }
        ("HEAD", "/") | ("HEAD", "/index.html") => {
            return write_secure_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                "",
                true,
                true,
            );
        }
        // Minimal zero-leak health endpoint (no file paths, no logs, no secrets)
        ("GET", "/__agv/health") => {
            let json = {
                let st = state.lock().unwrap();
                format!(
                    "{{\"ok\":true,\"status\":{},\"error_count\":{},\"warning_count\":{},\"last_duration_ms\":{},\"proxy_active\":{},\"security\":\"AES-256-GCM+HMAC-SHA256\"}}",
                    escape_json_str(st.status.as_str()),
                    st.error_count(),
                    st.warning_count(),
                    st.last_duration_ms,
                    !st.proxy_rules.is_empty()
                )
            };
            return write_secure_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &json,
                false,
                false,
            );
        }
        _ => {}
    }

    // 2. Authenticated & AES-256-GCM Encrypted Control Plane (/__agv/*)
    if path.starts_with("/__agv/") {
        if let Err(reason) = sec.verify_hmac_request(method, path, &headers, &body) {
            let err = format!("{{\"error\":{}}}", escape_json_str(reason));
            return write_secure_response(
                &mut stream,
                "401 Unauthorized",
                "application/json; charset=utf-8",
                &err,
                false,
                false,
            );
        }

        match (method, path) {
            ("GET", "/__agv/state") => {
                let plain_json = state.lock().unwrap().to_json();
                return write_encrypted_json(&mut stream, &sec, path, "200 OK", &plain_json);
            }
            ("POST", "/__agv/build") => {
                let st_clone = state.clone();
                let cmd_clone = custom_cmd.clone();
                std::thread::spawn(move || {
                    run_build(&st_clone, cmd_clone.as_deref());
                });
                return write_encrypted_json(&mut stream, &sec, path, "202 Accepted", "{\"ok\":true}");
            }
            ("POST", "/__agv/watch/toggle") => {
                let enabled = {
                    let mut st = state.lock().unwrap();
                    st.watch_enabled = !st.watch_enabled;
                    st.bump();
                    st.watch_enabled
                };
                let plain = format!("{{\"watch_enabled\":{}}}", enabled);
                return write_encrypted_json(&mut stream, &sec, path, "200 OK", &plain);
            }
            _ => {
                return write_secure_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    "{\"error\":\"Unknown control endpoint\"}",
                    false,
                    false,
                );
            }
        }
    }

    // 3. Loopback-Only Reverse Proxy Rules (auto-detected from vite.config / package.json or --proxy)
    let matched_proxy = {
        let st = state.lock().unwrap();
        st.proxy_rules
            .iter()
            .find(|r| {
                let pfx = r.prefix.trim_end_matches('/');
                path == pfx || path.starts_with(&format!("{}/", pfx))
            })
            .cloned()
    };

    if let Some(rule) = matched_proxy {
        if !is_safe_loopback_target(&rule.target_host_port) {
            return write_secure_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                "{\"error\":\"SSRF protection: non-loopback proxy target blocked\"}",
                false,
                false,
            );
        }
        return proxy_to_backend(&mut stream, method, raw_uri, &headers, &body, &rule.target_host_port);
    }

    // 4. Static Preview & Sandboxed Asset Serving
    match (method, path) {
        ("GET", p) => serve_preview_file(&mut stream, &state, p, false),
        ("HEAD", p) => serve_preview_file(&mut stream, &state, p, true),
        _ => write_secure_response(
            &mut stream,
            "404 Not Found",
            "application/json",
            "{\"error\":\"Not Found\"}",
            false,
            false,
        ),
    }
}

fn write_encrypted_json(
    stream: &mut TcpStream,
    sec: &SecurityContext,
    path: &str,
    status: &str,
    plaintext_json: &str,
) -> std::io::Result<()> {
    match sec.encrypt_json_envelope(path, plaintext_json) {
        Ok(envelope) => write_secure_response(
            stream,
            status,
            "application/json; charset=utf-8",
            &envelope,
            false,
            false,
        ),
        Err(_) => write_secure_response(
            stream,
            "500 Internal Server Error",
            "application/json",
            "{\"error\":\"Encryption failure\"}",
            false,
            false,
        ),
    }
}

fn proxy_to_backend(
    client: &mut TcpStream,
    method: &str,
    raw_uri: &str,
    headers: &[(String, String)],
    body: &[u8],
    target_host_port: &str,
) -> std::io::Result<()> {
    let mut upstream_opt = None;
    for attempt in 0..5 {
        match TcpStream::connect(target_host_port) {
            Ok(s) => {
                upstream_opt = Some(s);
                break;
            }
            Err(_) if attempt < 4 => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(_) => {}
        }
    }

    let Some(mut upstream) = upstream_opt else {
        let err_json = format!(
            "{{\"error\":{}}}",
            escape_json_str(&format!(
                "Backend server at {} is not reachable. Start the backend or pass --backend <cmd>.",
                target_host_port
            ))
        );
        return write_secure_response(
            client,
            "502 Bad Gateway",
            "application/json",
            &err_json,
            false,
            false,
        );
    };

    upstream.set_read_timeout(Some(Duration::from_secs(20)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(10)))?;

    write!(
        upstream,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        method, raw_uri, target_host_port
    )?;

    for (k, v) in headers {
        // Strip hop-by-hop and internal agv-viz auth headers so session credentials never leak to backend
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.to_ascii_lowercase().starts_with("x-agv-")
        {
            continue;
        }
        write!(upstream, "{}: {}\r\n", k, v)?;
    }
    write!(upstream, "\r\n")?;
    if !body.is_empty() {
        upstream.write_all(body)?;
    }
    upstream.flush()?;

    let _ = std::io::copy(&mut upstream, client);
    client.flush()
}

fn serve_preview_file(
    stream: &mut TcpStream,
    state: &SharedState,
    req_path: &str,
    head_only: bool,
) -> std::io::Result<()> {
    let (project_dir, status_str) = {
        let st = state.lock().unwrap();
        (st.project_dir.clone(), st.status.as_str().to_string())
    };

    let is_preview_route = req_path == "/preview" || req_path.starts_with("/preview/");
    let rel = req_path
        .strip_prefix("/preview")
        .unwrap_or(req_path)
        .trim_start_matches('/');

    // Reject null bytes, traversal, and URL-encoded traversal
    let rel_lower = rel.to_ascii_lowercase();
    if rel.contains("..") || rel.contains('\0') || rel_lower.contains("%2e") || rel_lower.contains("%2f") {
        return write_secure_response(stream, "403 Forbidden", "text/plain", "Forbidden", head_only, false);
    }

    let find_index_html = || {
        [
            "dist/index.html",
            "build/index.html",
            "out/index.html",
            "build/web/index.html",
            ".output/public/index.html",
            "public/index.html",
            "index.html",
        ]
        .iter()
        .filter_map(|p| safe_resolve_under_root(&project_dir, &project_dir.join(p)))
        .next()
    };

    let candidate_opt = if rel.is_empty() {
        find_index_html()
    } else {
        let direct = [
            project_dir.join("dist").join(rel),
            project_dir.join("build").join(rel),
            project_dir.join("out").join(rel),
            project_dir.join("build/web").join(rel),
            project_dir.join(".output/public").join(rel),
            project_dir.join("public").join(rel),
            project_dir.join(rel),
        ]
        .into_iter()
        .filter_map(|p| safe_resolve_under_root(&project_dir, &p))
        .next();

        if direct.is_none() && is_preview_route && !rel.contains('.') {
            find_index_html()
        } else {
            direct
        }
    };

    let Some(candidate) = candidate_opt else {
        if is_preview_route {
            return write_secure_response(
                stream,
                "404 Not Found",
                "text/html; charset=utf-8",
                "<html><body style='background:#0b0e14;color:#8b949e;font-family:sans-serif;display:grid;place-items:center;height:100vh;margin:0'><div style='text-align:center'><h3>No web entrypoint (index.html) found</h3><p style='font-size:13px;margin-top:8px'>Run a web build or check your project output directory.</p></div></body></html>",
                head_only,
                false,
            );
        }
        return write_secure_response(stream, "404 Not Found", "text/plain", "Not Found", head_only, false);
    };

    match std::fs::read(&candidate) {
        Ok(bytes) => {
            let ct = guess_content_type(&candidate);
            if ct.starts_with("text/html") && candidate == project_dir.join("index.html") {
                let text = String::from_utf8_lossy(&bytes);
                if text.contains(".tsx\"") || text.contains(".tsx'") || text.contains("/src/main.ts") {
                    let msg = if status_str == "compiling" {
                        "Compiling TypeScript/TSX bundle... Page will refresh automatically."
                    } else {
                        "Unbuilt TypeScript/TSX index.html detected. Ensure `npm run build` succeeded so `dist/index.html` is generated."
                    };
                    let refresh = if status_str == "compiling" {
                        "<meta http-equiv='refresh' content='2'>"
                    } else {
                        ""
                    };
                    let html = format!(
                        "<html><head>{}</head><body style='background:#0b0e14;color:#e6edf3;font-family:sans-serif;display:grid;place-items:center;height:100vh;margin:0;padding:20px;text-align:center'><div><h3 style='margin-bottom:8px'>agv-viz Preview</h3><p style='color:#8b949e;font-size:14px'>{}</p></div></body></html>",
                        refresh, msg
                    );
                    return write_secure_response(
                        stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        &html,
                        head_only,
                        false,
                    );
                }
            }

            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
                ct,
                bytes.len()
            )?;
            if !head_only {
                stream.write_all(&bytes)?;
            }
            stream.flush()
        }
        Err(_) => write_secure_response(stream, "404 Not Found", "text/plain", "Not Found", head_only, false),
    }
}

fn guess_content_type(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "txt" | "csv" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn write_secure_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    head_only: bool,
    is_dashboard: bool,
) -> std::io::Result<()> {
    let extra_headers = if is_dashboard {
        "X-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store, no-cache, must-revalidate\r\n{}Connection: close\r\n\r\n",
        status,
        content_type,
        body.len(),
        extra_headers
    )?;
    if !head_only {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}
