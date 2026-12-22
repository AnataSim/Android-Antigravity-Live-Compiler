use crate::json::parse_json;
use crate::state::{
    detect_has_npm_build, detect_has_web_preview, scan_project_files, BuildStatus, Diagnostic,
    ProjectKind, SharedState,
};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs the appropriate compiler for the project and updates SharedState live.
pub fn run_build(state: &SharedState, custom_cmd: Option<&str>) {
    let (project_dir, project_kind, has_npm_build) = {
        let mut st = state.lock().unwrap();
        if st.status == BuildStatus::Compiling {
            return;
        }
        st.status = BuildStatus::Compiling;
        st.build_count += 1;
        st.diagnostics.clear();
        st.logs.clear();
        st.has_npm_build = detect_has_npm_build(&st.project_dir);
        st.files = scan_project_files(&st.project_dir);
        if let Some(cmd) = custom_cmd {
            st.command_label = cmd.to_string();
        }
        st.bump();
        (
            st.project_dir.clone(),
            st.project_kind.clone(),
            st.has_npm_build,
        )
    };

    let start = Instant::now();
    let mut cmd = if let Some(c) = custom_cmd {
        let mut command = Command::new("sh");
        command.arg("-c").arg(c);
        command
    } else {
        match project_kind {
            ProjectKind::Rust => {
                let mut command = Command::new("cargo");
                command.args(["check", "--message-format=json"]);
                command
            }
            ProjectKind::WebTs => {
                if has_npm_build {
                    let mut command = Command::new("npm");
                    command.args(["run", "build"]);
                    command
                } else {
                    let mut command = Command::new("npx");
                    command.args(["tsc", "--noEmit", "--pretty", "false"]);
                    command
                }
            }
            ProjectKind::WebJs => {
                if has_npm_build {
                    let mut command = Command::new("npm");
                    command.args(["run", "build"]);
                    command
                } else {
                    let mut command = Command::new("sh");
                    command.arg("-c").arg("echo 'Static HTML/JS project ready.'");
                    command
                }
            }
            ProjectKind::Go => {
                let mut command = Command::new("go");
                command.args(["build", "./..."]);
                command
            }
            ProjectKind::Python => {
                let mut command = Command::new("python3");
                command.args(["-m", "compileall", "-q", "."]);
                command
            }
            ProjectKind::CMake => {
                let mut command = Command::new("sh");
                command.arg("-c").arg("cmake -B build && cmake --build build");
                command
            }
            ProjectKind::Make => Command::new("make"),
            ProjectKind::Gradle => {
                let mut command = Command::new("sh");
                if project_dir.join("gradlew").exists() {
                    command.arg("-c").arg("./gradlew classes");
                } else {
                    command.arg("-c").arg("gradle classes");
                }
                command
            }
            ProjectKind::Maven => {
                let mut command = Command::new("mvn");
                command.args(["-q", "compile"]);
                command
            }
            ProjectKind::Zig => {
                let mut command = Command::new("zig");
                command.arg("build");
                command
            }
            ProjectKind::DotNet => {
                let mut command = Command::new("dotnet");
                command.args(["build", "--nologo"]);
                command
            }
            ProjectKind::DartFlutter => {
                let mut command = Command::new("sh");
                if project_dir.join("web").is_dir() {
                    command.arg("-c").arg("flutter build web");
                } else {
                    command.arg("-c").arg("dart analyze");
                }
                command
            }
            ProjectKind::Php => {
                let mut command = Command::new("sh");
                command.arg("-c").arg("find . -maxdepth 4 -name '*.php' -not -path './vendor/*' -exec php -l {} +");
                command
            }
            ProjectKind::Unknown => {
                let mut command = Command::new("sh");
                command
                    .arg("-c")
                    .arg("echo 'No known build manifest detected. Pass --cmd \"<your compiler command>\" to compile any language.'");
                command
            }
        }
    };

    cmd.current_dir(&project_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child_res = cmd.spawn();
    let mut child = match child_res {
        Ok(c) => c,
        Err(e) => {
            let mut st = state.lock().unwrap();
            st.status = BuildStatus::Failed;
            st.last_duration_ms = start.elapsed().as_millis() as u64;
            st.logs.push(format!("Failed to launch compiler: {}", e));
            st.diagnostics.push(Diagnostic {
                level: "error".to_string(),
                code: Some("SPAWN_ERR".to_string()),
                message: format!("Failed to launch compiler: {}", e),
                file: None,
                line: None,
                column: None,
                rendered: None,
            });
            st.bump();
            return;
        }
    };

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let state_err = state.clone();
    let err_handle = std::thread::spawn(move || {
        if let Some(stderr) = stderr {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                let clean = truncate_str(&strip_ansi(&line), 4096);
                let mut st = state_err.lock().unwrap();
                if let Some(url) = extract_local_url(&clean) {
                    st.preview_url = Some(url);
                }
                if let Some(diag) = parse_tsc_or_generic_line(&clean) {
                    push_bounded_diag(&mut st.diagnostics, diag);
                }
                push_bounded_log(&mut st.logs, clean);
                st.bump();
            }
        }
    });

    if let Some(stdout) = stdout {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            let clean = truncate_str(&strip_ansi(&line), 4096);
            if project_kind == ProjectKind::Rust && custom_cmd.is_none() {
                if let Some(diag) = parse_cargo_json_line(&line) {
                    let mut st = state.lock().unwrap();
                    if let Some(ref rendered) = diag.rendered {
                        for rline in rendered.lines() {
                            push_bounded_log(&mut st.logs, truncate_str(rline, 4096));
                        }
                    }
                    push_bounded_diag(&mut st.diagnostics, diag);
                    st.bump();
                    continue;
                }
                if clean.trim_start().starts_with('{') {
                    continue;
                }
            }

            let mut st = state.lock().unwrap();
            if let Some(url) = extract_local_url(&clean) {
                st.preview_url = Some(url);
            }
            if let Some(diag) = parse_tsc_or_generic_line(&clean) {
                push_bounded_diag(&mut st.diagnostics, diag);
            }
            push_bounded_log(&mut st.logs, clean);
            st.bump();
        }
    }

    let _ = err_handle.join();
    let exit_ok = child.wait().map(|s| s.success()).unwrap_or(false);

    let mut st = state.lock().unwrap();
    st.last_duration_ms = start.elapsed().as_millis() as u64;
    st.has_web_preview = detect_has_web_preview(&st.project_dir);
    st.status = if exit_ok && st.error_count() == 0 {
        BuildStatus::Success
    } else {
        BuildStatus::Failed
    };
    st.bump();
}

const MAX_DIAGNOSTICS: usize = 200;
const MAX_LOGS: usize = 500;

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.len() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push_str(" ...[truncated]");
    out
}

fn push_bounded_log(logs: &mut Vec<String>, line: String) {
    if logs.len() >= MAX_LOGS {
        logs.remove(0);
    }
    logs.push(line);
}

fn push_bounded_diag(diags: &mut Vec<Diagnostic>, diag: Diagnostic) {
    if diags.len() < MAX_DIAGNOSTICS {
        diags.push(diag);
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Spawns an optional companion backend command (or auto-detected sibling Rust/Node backend if proxy target port is closed).
pub fn ensure_backend_running(state: &SharedState, backend_cmd: Option<String>) {
    let (project_dir, proxies) = {
        let st = state.lock().unwrap();
        (st.project_dir.clone(), st.proxy_rules.clone())
    };

    // 1. Explicit --backend command
    if let Some(cmd_str) = backend_cmd {
        spawn_backend_process(state.clone(), project_dir, cmd_str);
        return;
    }

    // 2. Auto-detect sibling/child backend when proxy points to a local port that isn't listening yet
    let Some(first_proxy) = proxies.first() else {
        return;
    };
    if is_port_reachable(&first_proxy.target_host_port) {
        let mut st = state.lock().unwrap();
        st.backend_status = Some(format!("Connected ({})", first_proxy.target_host_port));
        st.bump();
        return;
    }

    if let Some((workdir, auto_cmd)) = detect_companion_backend(&project_dir) {
        spawn_backend_process(state.clone(), workdir, auto_cmd);
    }
}

fn is_port_reachable(host_port: &str) -> bool {
    if let Ok(addr) = host_port.parse::<SocketAddr>() {
        TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
    } else {
        TcpStream::connect(host_port).is_ok()
    }
}

fn detect_companion_backend(project_dir: &Path) -> Option<(std::path::PathBuf, String)> {
    let mut candidates = Vec::new();
    if let Some(parent) = project_dir.parent() {
        candidates.push(parent.join("backend"));
        candidates.push(parent.join("server"));
        candidates.push(parent.join("api"));
        candidates.push(parent.to_path_buf());
    }
    candidates.push(project_dir.join("backend"));
    candidates.push(project_dir.join("server"));

    for dir in candidates {
        if dir == project_dir || crate::security::is_sensitive_path(&dir) {
            continue;
        }
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Some(bin_path) = find_prebuilt_rust_binary(&dir) {
                let workdir = dir.parent().unwrap_or(&dir).to_path_buf();
                return Some((workdir, shell_quote(&bin_path.to_string_lossy())));
            }
            let workdir = dir.parent().unwrap_or(&dir).to_path_buf();
            return Some((
                workdir,
                format!(
                    "cargo run --release --manifest-path {}",
                    shell_quote(&cargo_toml.to_string_lossy())
                ),
            ));
        }
        let pkg_json = dir.join("package.json");
        if pkg_json.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&pkg_json) {
                if raw.contains("\"start\"") {
                    return Some((dir, "npm start".to_string()));
                } else if raw.contains("\"dev\"") {
                    return Some((dir, "npm run dev".to_string()));
                }
            }
        }
    }
    None
}

fn find_prebuilt_rust_binary(backend_dir: &Path) -> Option<std::path::PathBuf> {
    let cargo_raw = std::fs::read_to_string(backend_dir.join("Cargo.toml")).ok()?;
    for line in cargo_raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name") {
            let val = rest.trim_start().strip_prefix('=')?.trim().trim_matches('"');
            if val.is_empty() || val.contains('/') || val.contains("..") {
                continue;
            }
            let release_bin = backend_dir.join("target").join("release").join(val);
            if release_bin.is_file() {
                return Some(release_bin);
            }
            let debug_bin = backend_dir.join("target").join("debug").join(val);
            if debug_bin.is_file() {
                return Some(debug_bin);
            }
        }
    }
    None
}

fn spawn_backend_process(state: SharedState, workdir: std::path::PathBuf, cmd_str: String) {
    {
        let mut st = state.lock().unwrap();
        st.backend_status = Some(format!("Starting: {}", cmd_str));
        st.bump();
    }

    std::thread::spawn(move || {
        let child = Command::new("sh")
            .arg("-c")
            .arg(&cmd_str)
            .current_dir(&workdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();

        match child {
            Ok(mut proc) => {
                {
                    let mut st = state.lock().unwrap();
                    st.backend_status = Some(format!("Running ({})", cmd_str));
                    st.bump();
                }
                // Drain BOTH stdout and stderr to prevent 64 KiB OS pipe buffer deadlocks
                if let Some(stdout) = proc.stdout.take() {
                    let st_out = state.clone();
                    std::thread::spawn(move || {
                        let reader = BufReader::new(stdout);
                        for line in reader.lines().map_while(Result::ok) {
                            let mut st = st_out.lock().unwrap();
                            push_bounded_log(
                                &mut st.logs,
                                truncate_str(&format!("[backend] {}", strip_ansi(&line)), 4096),
                            );
                            st.bump();
                        }
                    });
                }
                if let Some(stderr) = proc.stderr.take() {
                    let st_err = state.clone();
                    std::thread::spawn(move || {
                        let reader = BufReader::new(stderr);
                        for line in reader.lines().map_while(Result::ok) {
                            let mut st = st_err.lock().unwrap();
                            push_bounded_log(
                                &mut st.logs,
                                truncate_str(&format!("[backend] {}", strip_ansi(&line)), 4096),
                            );
                            st.bump();
                        }
                    });
                }
                let status = proc.wait();
                let mut st = state.lock().unwrap();
                st.backend_status =
                    Some(format!("Exited ({:?})", status.ok().and_then(|s| s.code())));
                st.bump();
            }
            Err(e) => {
                let mut st = state.lock().unwrap();
                st.backend_status = Some(format!("Failed: {}", e));
                st.bump();
            }
        }
    });
}

/// Parses a single `cargo --message-format=json` line into a Diagnostic if it's a compiler message.
pub fn parse_cargo_json_line(line: &str) -> Option<Diagnostic> {
    if !line.trim_start().starts_with('{') {
        return None;
    }
    let val = parse_json(line).ok()?;
    if val.get("reason")?.as_str()? != "compiler-message" {
        return None;
    }
    let msg = val.get("message")?;
    let raw_level = msg.get("level")?.as_str()?;
    if raw_level == "failure-note" {
        return None;
    }
    // Strictly normalize level to prevent HTML attribute injection via crafted JSON
    let level = match raw_level {
        "error" | "error: internal compiler error" => "error",
        "warning" => "warning",
        _ => "note",
    }
    .to_string();

    let message = truncate_str(msg.get("message")?.as_str()?, 2048);
    let code = msg
        .get("code")
        .and_then(|c| c.get("code"))
        .and_then(|c| c.as_str())
        .map(|s| truncate_str(s, 64));
    let rendered = msg
        .get("rendered")
        .and_then(|r| r.as_str())
        .map(|s| truncate_str(s, 8192));

    let mut file = None;
    let mut line_num = None;
    let mut col_num = None;

    if let Some(spans) = msg.get("spans").and_then(|s| s.as_array()) {
        let primary = spans
            .iter()
            .find(|s| matches!(s.get("is_primary"), Some(crate::json::JsonValue::Bool(true))))
            .or_else(|| spans.first());
        if let Some(span) = primary {
            file = span
                .get("file_name")
                .and_then(|f| f.as_str())
                .map(|s| truncate_str(s, 512));
            line_num = span.get("line_start").and_then(|l| l.as_u64());
            col_num = span.get("column_start").and_then(|c| c.as_u64());
        }
    }

    Some(Diagnostic {
        level,
        code,
        message,
        file,
        line: line_num,
        column: col_num,
        rendered,
    })
}

/// Universal diagnostic parser supporting:
/// - TypeScript / C# / MSBuild: `file(line,col): error CODE: msg` & `file:line:col - error CODE: msg`
/// - GCC / Clang / Zig / Java / Kotlin / Rustc: `file:line:col: error: msg` & `file:line: error: msg`
/// - Go: `./main.go:12:5: undefined: foo`
/// - Python: `SyntaxError: ...` / `File "app.py", line 10`
/// - PHP: `Parse error: ... in file.php on line 10`
pub fn parse_tsc_or_generic_line(line: &str) -> Option<Diagnostic> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Format 1: TypeScript / MSBuild / C# -> src/index.ts(10,5): error TS2322: Type '...'
    if let Some(paren_start) = trimmed.find('(') {
        if let Some(paren_end) = trimmed[paren_start..].find("): ") {
            let file = &trimmed[..paren_start];
            let coords = &trimmed[paren_start + 1..paren_start + paren_end];
            let rest = &trimmed[paren_start + paren_end + 3..];
            let mut coord_parts = coords.split(',');
            if let (Some(l), Some(c)) = (coord_parts.next(), coord_parts.next()) {
                if let (Ok(line_n), Ok(col_n)) = (l.trim().parse::<u64>(), c.trim().parse::<u64>()) {
                    return build_ts_diag(file, line_n, col_n, rest, trimmed);
                }
            }
        }
    }

    // Format 2: TypeScript colon style -> src/App.tsx:10:5 - error TS2322: Type '...'
    if let Some((loc_part, rest)) = trimmed.split_once(" - ") {
        let parts: Vec<&str> = loc_part.rsplitn(3, ':').collect();
        if parts.len() == 3 {
            if let (Ok(col_n), Ok(line_n)) =
                (parts[0].trim().parse::<u64>(), parts[1].trim().parse::<u64>())
            {
                return build_ts_diag(parts[2], line_n, col_n, rest.trim(), trimmed);
            }
        }
    }

    // Format 3: GCC / Clang / Go / Zig / Java / Swift -> file:line:col: error: msg  OR  file:line: error: msg
    if let Some(diag) = parse_colon_style_diag(trimmed) {
        return Some(diag);
    }

    // Format 4: Python syntax/compileall errors -> SyntaxError: invalid syntax (app.py, line 10)
    for err_kind in [
        "SyntaxError:",
        "IndentationError:",
        "TabError:",
        "NameError:",
        "TypeError:",
    ] {
        if trimmed.starts_with(err_kind) {
            return Some(Diagnostic {
                level: "error".to_string(),
                code: Some(err_kind.trim_end_matches(':').to_string()),
                message: trimmed[err_kind.len()..].trim().to_string(),
                file: None,
                line: None,
                column: None,
                rendered: Some(trimmed.to_string()),
            });
        }
    }

    // Format 5: PHP lint -> Parse error: ... in /path/foo.php on line 12
    if let Some(after_parse) = trimmed
        .strip_prefix("Parse error:")
        .or_else(|| trimmed.strip_prefix("Fatal error:"))
    {
        if let Some((msg_part, loc_part)) = after_parse.rsplit_once(" in ") {
            if let Some((file, line_str)) = loc_part.rsplit_once(" on line ") {
                return Some(Diagnostic {
                    level: "error".to_string(),
                    code: Some("PHP".to_string()),
                    message: msg_part.trim().to_string(),
                    file: Some(file.trim().to_string()),
                    line: line_str.trim().parse::<u64>().ok(),
                    column: None,
                    rendered: Some(trimmed.to_string()),
                });
            }
        }
    }

    None
}

fn parse_colon_style_diag(trimmed: &str) -> Option<Diagnostic> {
    // Avoid matching URLs like http://localhost:5173
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return None;
    }

    let parts: Vec<&str> = trimmed.splitn(4, ':').collect();
    if parts.len() < 3 {
        return None;
    }
    let file = parts[0].trim();
    if file.is_empty() || file.contains(' ') {
        return None;
    }
    let line_n = parts[1].trim().parse::<u64>().ok()?;

    // Case A: file:line:col: rest
    if parts.len() == 4 {
        if let Ok(col_n) = parts[2].trim().parse::<u64>() {
            let rest = parts[3].trim();
            return classify_colon_rest(file, line_n, Some(col_n), rest, trimmed);
        }
    }

    // Case B: file:line: rest (e.g. javac: Main.java:10: error: ';' expected)
    let rest_idx = trimmed.find(':')? + 1;
    let after_file = &trimmed[rest_idx..];
    let second_colon = after_file.find(':')?;
    let rest = after_file[second_colon + 1..].trim();
    classify_colon_rest(file, line_n, None, rest, trimmed)
}

fn classify_colon_rest(
    file: &str,
    line_n: u64,
    col_n: Option<u64>,
    rest: &str,
    raw: &str,
) -> Option<Diagnostic> {
    let lower = rest.to_ascii_lowercase();
    if lower.starts_with("error:") || lower.starts_with("fatal error:") {
        let msg = rest.split_once(':').map(|(_, m)| m.trim()).unwrap_or(rest);
        return Some(Diagnostic {
            level: "error".to_string(),
            code: None,
            message: msg.to_string(),
            file: Some(file.to_string()),
            line: Some(line_n),
            column: col_n,
            rendered: Some(raw.to_string()),
        });
    }
    if lower.starts_with("warning:") {
        let msg = rest.split_once(':').map(|(_, m)| m.trim()).unwrap_or(rest);
        return Some(Diagnostic {
            level: "warning".to_string(),
            code: None,
            message: msg.to_string(),
            file: Some(file.to_string()),
            line: Some(line_n),
            column: col_n,
            rendered: Some(raw.to_string()),
        });
    }
    // Go compiler errors omit "error:" prefix, e.g. "./main.go:12:5: undefined: foo"
    if file.ends_with(".go") && col_n.is_some() && !rest.is_empty() {
        return Some(Diagnostic {
            level: "error".to_string(),
            code: Some("GO".to_string()),
            message: rest.to_string(),
            file: Some(file.to_string()),
            line: Some(line_n),
            column: col_n,
            rendered: Some(raw.to_string()),
        });
    }
    None
}

fn build_ts_diag(file: &str, line_n: u64, col_n: u64, rest: &str, raw: &str) -> Option<Diagnostic> {
    let level = if rest.starts_with("error") {
        "error"
    } else if rest.starts_with("warning") {
        "warning"
    } else {
        return None;
    };
    let after_level = rest.strip_prefix(level).unwrap_or(rest).trim_start();
    let (code, msg) = if let Some(colon) = after_level.find(':') {
        (
            Some(after_level[..colon].trim().to_string()),
            after_level[colon + 1..].trim().to_string(),
        )
    } else {
        (None, after_level.to_string())
    };
    Some(Diagnostic {
        level: level.to_string(),
        code,
        message: msg,
        file: Some(file.to_string()),
        line: Some(line_n),
        column: Some(col_n),
        rendered: Some(raw.to_string()),
    })
}

/// Extracts a local dev server URL (e.g. http://localhost:5173) if present in output.
pub fn extract_local_url(line: &str) -> Option<String> {
    for prefix in ["http://localhost:", "http://127.0.0.1:"] {
        if let Some(idx) = line.find(prefix) {
            let rest = &line[idx..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']'))
                .unwrap_or(rest.len());
            return Some(rest[..end].to_string());
        }
    }
    None
}

/// Strips ANSI escape codes from compiler output.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&nc) = chars.peek() {
                    chars.next();
                    if nc.is_ascii_alphabetic() {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_universal_parsers() {
        // TypeScript
        let ts = parse_tsc_or_generic_line("src/App.tsx(12,4): error TS2322: Type 'string' is not assignable").unwrap();
        assert_eq!(ts.level, "error");
        assert_eq!(ts.code.as_deref(), Some("TS2322"));
        assert_eq!(ts.line, Some(12));

        // GCC / Clang / Zig
        let gcc = parse_tsc_or_generic_line("src/main.cpp:42:10: error: expected ';' before '}' token").unwrap();
        assert_eq!(gcc.level, "error");
        assert_eq!(gcc.file.as_deref(), Some("src/main.cpp"));
        assert_eq!(gcc.line, Some(42));
        assert_eq!(gcc.column, Some(10));

        // Go
        let go = parse_tsc_or_generic_line("./main.go:15:2: undefined: fmt.Printl").unwrap();
        assert_eq!(go.level, "error");
        assert_eq!(go.code.as_deref(), Some("GO"));
        assert_eq!(go.line, Some(15));

        // Java (javac)
        let java = parse_tsc_or_generic_line("Main.java:8: error: ';' expected").unwrap();
        assert_eq!(java.level, "error");
        assert_eq!(java.file.as_deref(), Some("Main.java"));
        assert_eq!(java.line, Some(8));

        // Python
        let py = parse_tsc_or_generic_line("SyntaxError: invalid syntax").unwrap();
        assert_eq!(py.level, "error");
        assert_eq!(py.code.as_deref(), Some("SyntaxError"));

        // PHP
        let php = parse_tsc_or_generic_line("Parse error: syntax error, unexpected '}' in index.php on line 19").unwrap();
        assert_eq!(php.level, "error");
        assert_eq!(php.file.as_deref(), Some("index.php"));
        assert_eq!(php.line, Some(19));
    }
}
