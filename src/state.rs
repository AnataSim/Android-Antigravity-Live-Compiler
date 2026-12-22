use crate::json::{escape_json_str, parse_json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq)]
pub enum ProjectKind {
    Rust,
    WebTs,
    WebJs,
    Go,
    Python,
    CMake,
    Make,
    Gradle,
    Maven,
    Zig,
    DotNet,
    DartFlutter,
    Php,
    Unknown,
}

impl ProjectKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProjectKind::Rust => "rust",
            ProjectKind::WebTs => "web-ts",
            ProjectKind::WebJs => "web-js",
            ProjectKind::Go => "go",
            ProjectKind::Python => "python",
            ProjectKind::CMake => "cmake",
            ProjectKind::Make => "make",
            ProjectKind::Gradle => "gradle",
            ProjectKind::Maven => "maven",
            ProjectKind::Zig => "zig",
            ProjectKind::DotNet => "dotnet",
            ProjectKind::DartFlutter => "dart-flutter",
            ProjectKind::Php => "php",
            ProjectKind::Unknown => "unknown",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ProjectKind::Rust => "Rust (Cargo / rustc)",
            ProjectKind::WebTs => "Web / TypeScript (Vite / TSX / Vue / Svelte / tsc)",
            ProjectKind::WebJs => "Web / JavaScript (npm / Static HTML)",
            ProjectKind::Go => "Go (go build)",
            ProjectKind::Python => "Python (compileall / syntax check)",
            ProjectKind::CMake => "C / C++ (CMake)",
            ProjectKind::Make => "C / C++ / Universal (Make)",
            ProjectKind::Gradle => "Java / Kotlin (Gradle)",
            ProjectKind::Maven => "Java (Maven)",
            ProjectKind::Zig => "Zig (zig build)",
            ProjectKind::DotNet => "C# / .NET (dotnet build)",
            ProjectKind::DartFlutter => "Dart / Flutter (analyze / web)",
            ProjectKind::Php => "PHP (php -l)",
            ProjectKind::Unknown => "Universal / Custom Command",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BuildStatus {
    Idle,
    Compiling,
    Success,
    Failed,
}

impl BuildStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            BuildStatus::Idle => "idle",
            BuildStatus::Compiling => "compiling",
            BuildStatus::Success => "success",
            BuildStatus::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProxyRule {
    pub prefix: String,
    pub target_host_port: String, // e.g. "127.0.0.1:3001"
}

impl ProxyRule {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"prefix\":{},\"target\":{}}}",
            escape_json_str(&self.prefix),
            escape_json_str(&format!("http://{}", self.target_host_port))
        )
    }
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub level: String, // "error" | "warning" | "note"
    pub code: Option<String>,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<u64>,
    pub column: Option<u64>,
    pub rendered: Option<String>,
}

impl Diagnostic {
    pub fn to_json(&self) -> String {
        let code_json = match &self.code {
            Some(c) => escape_json_str(c),
            None => "null".to_string(),
        };
        let file_json = match &self.file {
            Some(f) => escape_json_str(f),
            None => "null".to_string(),
        };
        let line_json = match self.line {
            Some(l) => l.to_string(),
            None => "null".to_string(),
        };
        let col_json = match self.column {
            Some(c) => c.to_string(),
            None => "null".to_string(),
        };
        let rendered_json = match &self.rendered {
            Some(r) => escape_json_str(r),
            None => "null".to_string(),
        };
        format!(
            "{{\"level\":{},\"code\":{},\"message\":{},\"file\":{},\"line\":{},\"column\":{},\"rendered\":{}}}",
            escape_json_str(&self.level),
            code_json,
            escape_json_str(&self.message),
            file_json,
            line_json,
            col_json,
            rendered_json
        )
    }
}

#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

impl FileEntry {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"path\":{},\"is_dir\":{},\"size\":{}}}",
            escape_json_str(&self.path),
            self.is_dir,
            self.size
        )
    }
}

pub struct AppState {
    pub project_dir: PathBuf,
    pub project_name: String,
    pub project_kind: ProjectKind,
    pub has_npm_build: bool,
    pub has_web_preview: bool,
    pub command_label: String,
    pub status: BuildStatus,
    pub watch_enabled: bool,
    pub build_count: u64,
    pub last_duration_ms: u64,
    pub last_updated_epoch: u64,
    pub preview_url: Option<String>,
    pub proxy_rules: Vec<ProxyRule>,
    pub backend_status: Option<String>,
    pub diagnostics: Vec<Diagnostic>,
    pub logs: Vec<String>,
    pub files: Vec<FileEntry>,
    pub version: u64,
}

impl AppState {
    pub fn new(project_dir: PathBuf) -> Self {
        // If user pointed at a monorepo root that has frontend/package.json and no root Cargo.toml/package.json,
        // keep project_dir as given unless frontend/ is clearly the web target.
        let project_name = project_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string();
        let project_kind = detect_project_kind(&project_dir);
        let has_npm_build = detect_has_npm_build(&project_dir);
        let has_web_preview = detect_has_web_preview(&project_dir);
        let command_label = default_command_label(&project_kind, has_npm_build).to_string();
        let proxy_rules = detect_proxy_rules(&project_dir);
        let files = scan_project_files(&project_dir);

        Self {
            project_dir,
            project_name,
            project_kind,
            has_npm_build,
            has_web_preview,
            command_label,
            status: BuildStatus::Idle,
            watch_enabled: true,
            build_count: 0,
            last_duration_ms: 0,
            last_updated_epoch: now_epoch(),
            preview_url: None,
            proxy_rules,
            backend_status: None,
            diagnostics: Vec::new(),
            logs: Vec::new(),
            files,
            version: 1,
        }
    }

    pub fn bump(&mut self) {
        self.version += 1;
        self.last_updated_epoch = now_epoch();
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.level == "error").count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.level == "warning").count()
    }

    pub fn to_json(&self) -> String {
        let diags: Vec<String> = self.diagnostics.iter().map(|d| d.to_json()).collect();
        let logs: Vec<String> = self.logs.iter().map(|l| escape_json_str(l)).collect();
        let files: Vec<String> = self.files.iter().map(|f| f.to_json()).collect();
        let proxies: Vec<String> = self.proxy_rules.iter().map(|p| p.to_json()).collect();
        let preview = match &self.preview_url {
            Some(u) => escape_json_str(u),
            None => "null".to_string(),
        };
        let backend = match &self.backend_status {
            Some(b) => escape_json_str(b),
            None => "null".to_string(),
        };

        format!(
            concat!(
                "{{",
                "\"project_name\":{},",
                "\"project_dir\":{},",
                "\"project_kind\":{},",
                "\"project_kind_label\":{},",
                "\"has_web_preview\":{},",
                "\"command_label\":{},",
                "\"status\":{},",
                "\"watch_enabled\":{},",
                "\"build_count\":{},",
                "\"last_duration_ms\":{},",
                "\"last_updated_epoch\":{},",
                "\"error_count\":{},",
                "\"warning_count\":{},",
                "\"preview_url\":{},",
                "\"backend_status\":{},",
                "\"proxies\":[{}],",
                "\"version\":{},",
                "\"diagnostics\":[{}],",
                "\"logs\":[{}],",
                "\"files\":[{}]",
                "}}"
            ),
            escape_json_str(&self.project_name),
            escape_json_str(&self.project_dir.to_string_lossy()),
            escape_json_str(self.project_kind.as_str()),
            escape_json_str(self.project_kind.label()),
            self.has_web_preview || self.preview_url.is_some(),
            escape_json_str(&self.command_label),
            escape_json_str(self.status.as_str()),
            self.watch_enabled,
            self.build_count,
            self.last_duration_ms,
            self.last_updated_epoch,
            self.error_count(),
            self.warning_count(),
            preview,
            backend,
            proxies.join(","),
            self.version,
            diags.join(","),
            logs.join(","),
            files.join(",")
        )
    }
}

pub type SharedState = Arc<Mutex<AppState>>;

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn detect_project_kind(dir: &Path) -> ProjectKind {
    if dir.join("Cargo.toml").exists() {
        ProjectKind::Rust
    } else if dir.join("go.mod").exists() {
        ProjectKind::Go
    } else if dir.join("tsconfig.json").exists() {
        ProjectKind::WebTs
    } else if dir.join("package.json").exists() || dir.join("index.html").exists() {
        ProjectKind::WebJs
    } else if dir.join("CMakeLists.txt").exists() {
        ProjectKind::CMake
    } else if dir.join("build.zig").exists() {
        ProjectKind::Zig
    } else if dir.join("build.gradle").exists() || dir.join("build.gradle.kts").exists() {
        ProjectKind::Gradle
    } else if dir.join("pom.xml").exists() {
        ProjectKind::Maven
    } else if dir.join("pubspec.yaml").exists() {
        ProjectKind::DartFlutter
    } else if dir.join("pyproject.toml").exists()
        || dir.join("requirements.txt").exists()
        || dir.join("setup.py").exists()
        || has_file_with_ext(dir, "py")
    {
        ProjectKind::Python
    } else if has_file_with_ext(dir, "csproj") || has_file_with_ext(dir, "sln") {
        ProjectKind::DotNet
    } else if dir.join("composer.json").exists() || has_file_with_ext(dir, "php") {
        ProjectKind::Php
    } else if dir.join("Makefile").exists() || dir.join("makefile").exists() {
        ProjectKind::Make
    } else {
        ProjectKind::Unknown
    }
}

fn has_file_with_ext(dir: &Path, ext: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case(ext))
            .unwrap_or(false)
    })
}

pub fn detect_has_npm_build(dir: &Path) -> bool {
    let pkg_path = dir.join("package.json");
    let Ok(raw) = std::fs::read_to_string(pkg_path) else {
        return false;
    };
    let Ok(val) = parse_json(&raw) else {
        return false;
    };
    val.get("scripts")
        .and_then(|s| s.get("build"))
        .and_then(|b| b.as_str())
        .is_some()
}

pub fn detect_has_web_preview(dir: &Path) -> bool {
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
    .any(|p| dir.join(p).is_file())
}

pub fn default_command_label(kind: &ProjectKind, has_npm_build: bool) -> &'static str {
    match kind {
        ProjectKind::Rust => "cargo check --message-format=json",
        ProjectKind::WebTs => {
            if has_npm_build {
                "npm run build"
            } else {
                "npx tsc --noEmit"
            }
        }
        ProjectKind::WebJs => {
            if has_npm_build {
                "npm run build"
            } else {
                "static HTML validation"
            }
        }
        ProjectKind::Go => "go build ./...",
        ProjectKind::Python => "python3 -m compileall -q .",
        ProjectKind::CMake => "cmake -B build && cmake --build build",
        ProjectKind::Make => "make",
        ProjectKind::Gradle => "gradle build / ./gradlew compileJava",
        ProjectKind::Maven => "mvn -q compile",
        ProjectKind::Zig => "zig build",
        ProjectKind::DotNet => "dotnet build --nologo",
        ProjectKind::DartFlutter => "dart analyze / flutter build web",
        ProjectKind::Php => "php -l (lint all .php)",
        ProjectKind::Unknown => "custom command (--cmd)",
    }
}

/// Parses a proxy target URL like "http://127.0.0.1:3001" or "localhost:3001" into "127.0.0.1:3001".
pub fn normalize_host_port(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next()?.trim();
    if host_port.is_empty() || !host_port.contains(':') {
        return None;
    }
    let normalized = if let Some(port) = host_port.strip_prefix("localhost:") {
        format!("127.0.0.1:{}", port)
    } else {
        host_port.to_string()
    };
    Some(normalized)
}

/// Parses CLI `--proxy` spec: either `/api=http://127.0.0.1:3001` or `http://127.0.0.1:3001` (defaults prefix to `/api`).
/// Strictly enforces loopback-only targets to prevent SSRF.
pub fn parse_proxy_spec(spec: &str) -> Option<ProxyRule> {
    if let Some((prefix, target)) = spec.split_once('=') {
        let p = prefix.trim();
        let norm_prefix = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{}", p)
        };
        let host_port = normalize_host_port(target)?;
        if !crate::security::is_safe_loopback_target(&host_port) {
            return None;
        }
        Some(ProxyRule {
            prefix: norm_prefix,
            target_host_port: host_port,
        })
    } else {
        let host_port = normalize_host_port(spec)?;
        if !crate::security::is_safe_loopback_target(&host_port) {
            return None;
        }
        Some(ProxyRule {
            prefix: "/api".to_string(),
            target_host_port: host_port,
        })
    }
}

/// Automatically detects proxy rules from `vite.config.{ts,js,mjs}` and `package.json`.
/// Only loopback targets (`127.0.0.1` / `localhost` >= port 1024) are permitted.
pub fn detect_proxy_rules(dir: &Path) -> Vec<ProxyRule> {
    let mut rules = Vec::new();

    // 1. Check vite.config.{ts,js,mjs,mts}
    for name in [
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mjs",
        "vite.config.mts",
    ] {
        let path = dir.join(name);
        if let Ok(content) = std::fs::read_to_string(&path) {
            extract_vite_proxies(&content, &mut rules);
        }
    }

    // 2. Check package.json "proxy": "http://..."
    if let Ok(raw) = std::fs::read_to_string(dir.join("package.json")) {
        if let Ok(val) = parse_json(&raw) {
            if let Some(proxy_str) = val.get("proxy").and_then(|p| p.as_str()) {
                if let Some(hp) = normalize_host_port(proxy_str) {
                    if crate::security::is_safe_loopback_target(&hp)
                        && !rules.iter().any(|r| r.prefix == "/api")
                    {
                        rules.push(ProxyRule {
                            prefix: "/api".to_string(),
                            target_host_port: hp,
                        });
                    }
                }
            }
        }
    }

    rules.retain(|r| crate::security::is_safe_loopback_target(&r.target_host_port));
    rules
}

fn extract_vite_proxies(content: &str, out: &mut Vec<ProxyRule>) {
    let Some(proxy_idx) = content.find("proxy") else {
        return;
    };
    let after_proxy = &content[proxy_idx..];
    let Some(open_brace) = after_proxy.find('{') else {
        return;
    };
    // Extract balanced brace block for `proxy: { ... }`
    let block_slice = &after_proxy[open_brace + 1..];
    let mut depth = 1i32;
    let mut end_idx = block_slice.len();
    for (idx, ch) in block_slice.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end_idx = idx;
                    break;
                }
            }
            _ => {}
        }
    }
    let proxy_body = &block_slice[..end_idx];

    // Scan top-level entries inside proxy: { '/api': { target: 'http://...' } } or '/api': 'http://...'
    let bytes = proxy_body.as_bytes();
    let mut i = 0;
    let mut inner_depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                inner_depth += 1;
                i += 1;
            }
            b'}' => {
                inner_depth -= 1;
                i += 1;
            }
            q @ (b'\'' | b'"') if inner_depth == 0 => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let key = &proxy_body[start..i];
                i += 1;
                if key.starts_with('/') {
                    // Find target URL after ':'
                    let rest = &proxy_body[i..];
                    if let Some(target) = extract_target_from_entry(rest) {
                        if let Some(hp) = normalize_host_port(&target) {
                            if !out.iter().any(|r| r.prefix == key) {
                                out.push(ProxyRule {
                                    prefix: key.to_string(),
                                    target_host_port: hp,
                                });
                            }
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
}

fn extract_target_from_entry(rest: &str) -> Option<String> {
    let trimmed = rest.trim_start().strip_prefix(':')?.trim_start();
    if trimmed.starts_with('\'') || trimmed.starts_with('"') {
        let q = trimmed.chars().next()?;
        let inner = &trimmed[1..];
        let end = inner.find(q)?;
        return Some(inner[..end].to_string());
    }
    if trimmed.starts_with('{') {
        let close = trimmed.find('}')?;
        let obj = &trimmed[..close];
        let t_idx = obj.find("target")?;
        let after_t = obj[t_idx + "target".len()..].trim_start().strip_prefix(':')?.trim_start();
        let q = after_t.chars().next()?;
        if q == '\'' || q == '"' {
            let inner = &after_t[1..];
            let end = inner.find(q)?;
            return Some(inner[..end].to_string());
        }
    }
    None
}

pub fn scan_project_files(root: &Path) -> Vec<FileEntry> {
    let mut out = Vec::new();
    walk_dir(root, root, 0, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn walk_dir(root: &Path, dir: &Path, depth: usize, out: &mut Vec<FileEntry>) {
    if depth > 4 || out.len() > 250 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if crate::security::is_sensitive_path(&path) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | "dist" | ".next" | ".cache"
        ) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();
        let is_dir = meta.is_dir();
        out.push(FileEntry {
            path: rel,
            is_dir,
            size: if is_dir { 0 } else { meta.len() },
        });
        if is_dir {
            walk_dir(root, &path, depth + 1, out);
        }
    }
}
