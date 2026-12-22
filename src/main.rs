mod compiler;
mod crypto;
mod json;
mod mcp;
mod security;
mod server;
mod state;
mod watcher;

use security::{validate_project_dir, SecurityContext};
use state::{parse_proxy_spec, AppState};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn print_usage() {
    eprintln!(
        "agv-viz — Secure Native Rust Compiler Visualizer & Antigravity MCP Server\n\
         Security: AES-256-GCM Payload Encryption + HMAC-SHA256 Anti-Replay Auth + Path Jail\n\n\
         USAGE:\n\
         \tagv-viz dev [OPTIONS]    Start live compiler visualizer (like npm run dev)\n\
         \tagv-viz mcp [OPTIONS]    Start Antigravity MCP stdio server + live visualizer\n\n\
         OPTIONS:\n\
         \t--project <DIR>          Target project directory (default: current directory)\n\
         \t--port <PORT>            HTTP dashboard port (default: 4747)\n\
         \t--host <HOST>            HTTP bind host (default: 127.0.0.1, loopback-only)\n\
         \t--cmd <COMMAND>          Custom compiler/build command\n\
         \t--backend <COMMAND>      Optional companion backend server command to run\n\
         \t--proxy <PREFIX=URL>     Loopback-only reverse proxy (e.g. /api=http://127.0.0.1:3001)\n\
         \t--no-watch               Disable automatic file watching\n\
         \t-h, --help               Show this help message"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return;
    }

    let mode = args[0].as_str();
    let mut project_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut port: u16 = 4747;
    let mut host = "127.0.0.1".to_string();
    let mut custom_cmd: Option<String> = None;
    let mut backend_cmd: Option<String> = None;
    let mut cli_proxies: Vec<String> = Vec::new();
    let mut watch_enabled = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--project" if i + 1 < args.len() => {
                project_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(4747);
                i += 2;
            }
            "--host" if i + 1 < args.len() => {
                let candidate = args[i + 1].clone();
                if candidate != "127.0.0.1" && candidate != "localhost" {
                    eprintln!("SECURITY BLOCK: Only loopback binding (127.0.0.1 / localhost) is permitted.");
                    std::process::exit(1);
                }
                host = candidate;
                i += 2;
            }
            "--cmd" if i + 1 < args.len() => {
                custom_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--backend" if i + 1 < args.len() => {
                backend_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--proxy" if i + 1 < args.len() => {
                cli_proxies.push(args[i + 1].clone());
                i += 2;
            }
            "--no-watch" => {
                watch_enabled = false;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    // Strict zero-trust validation on target project directory (blocks .gemini, transcripts, tokens, /etc, etc.)
    let mut project_dir = match validate_project_dir(&project_dir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    // Smart monorepo detection: if pointing at a root folder that has no Cargo.toml/package.json/index.html,
    // but contains a `frontend/` directory with package.json, automatically target `frontend/`.
    if !project_dir.join("Cargo.toml").exists()
        && !project_dir.join("package.json").exists()
        && !project_dir.join("index.html").exists()
        && project_dir.join("frontend").join("package.json").exists()
    {
        if let Ok(fe) = validate_project_dir(&project_dir.join("frontend")) {
            project_dir = fe;
        }
    }

    let sec = Arc::new(SecurityContext::new().unwrap_or_else(|e| {
        eprintln!("FATAL: Failed to initialize cryptographic context: {}", e);
        std::process::exit(1);
    }));

    let mut app_state = AppState::new(project_dir);
    app_state.watch_enabled = watch_enabled;
    if let Some(ref c) = custom_cmd {
        app_state.command_label = c.clone();
    }
    for spec in &cli_proxies {
        match parse_proxy_spec(spec) {
            Some(rule) => {
                app_state.proxy_rules.retain(|r| r.prefix != rule.prefix);
                app_state.proxy_rules.push(rule);
            }
            None => {
                eprintln!(
                    "SECURITY BLOCK: Ignored unsafe proxy spec '{}' (only loopback targets port >= 1024 allowed)",
                    spec
                );
            }
        }
    }

    if !app_state.proxy_rules.is_empty() {
        for r in &app_state.proxy_rules {
            eprintln!("agv-viz proxy active: {} -> http://{}", r.prefix, r.target_host_port);
        }
    }

    let shared = Arc::new(Mutex::new(app_state));

    match mode {
        "dev" => {
            compiler::ensure_backend_running(&shared, backend_cmd);

            let st_init = shared.clone();
            let cmd_init = custom_cmd.clone();
            std::thread::spawn(move || {
                compiler::run_build(&st_init, cmd_init.as_deref());
            });

            watcher::spawn_watcher(shared.clone(), custom_cmd.clone());

            if let Err(e) = server::start_server(&host, port, shared, sec, custom_cmd) {
                eprintln!("Server error: {}", e);
                std::process::exit(1);
            }
        }
        "mcp" => {
            compiler::ensure_backend_running(&shared, backend_cmd);

            let dashboard_url = format!("http://{}:{}", host, port);
            let st_srv = shared.clone();
            let cmd_srv = custom_cmd.clone();
            let host_srv = host.clone();
            let sec_srv = sec.clone();
            std::thread::spawn(move || {
                let _ = server::start_server(&host_srv, port, st_srv, sec_srv, cmd_srv);
            });

            watcher::spawn_watcher(shared.clone(), custom_cmd.clone());
            mcp::run_mcp_stdio(shared, dashboard_url, custom_cmd);
        }
        other => {
            eprintln!("Unknown mode: '{}'\n", other);
            print_usage();
            std::process::exit(1);
        }
    }
}
