# Android Antigravity Live Compiler (`agv-viz` & `/compile` Skill)

[![Platform: Antigravity Android Only](https://img.shields.io/badge/Platform-Antigravity%20Android%20Only-3ddc84.svg?logo=android&logoColor=white)](https://github.com/AnataSim/Android-Antigravity-Live-Compiler)
[![Language: Rust](https://img.shields.io/badge/Rust-Native%20Zero--Deps-orange.svg)](https://www.rust-lang.org/)
[![Security: AES-256-GCM + HMAC-SHA256](https://img.shields.io/badge/Security-AES--256--GCM%20%2B%20HMAC--SHA256-blueviolet.svg)](./SECURITY.md)
[![Antigravity Skill: /compile](https://img.shields.io/badge/Antigravity%20Skill-%2Fcompile-58a6ff.svg)](./.agents/skills/compile/SKILL.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

> **Android-Only Native Rust live compiler visualizer, full-stack loopback reverse proxy, MCP server, and auto-discovered `/compile` Skill built exclusively for the Google Antigravity Android App.**

---

## Why Android Only?

On **Antigravity Desktop** and **Web**, developers already have direct terminal access to run `npm run dev`, `cargo watch`, or local build watchers manually.
On **Antigravity Android**, there is no local desktop terminal — **`agv-viz` (`/compile`)** bridges that gap by giving Android users a zero-dependency, mobile-optimized live compiler dashboard and one-tap full-page **`Show Preview`** directly inside the Antigravity Android Preview pane.

---

## Metadata

| Field | Value |
| :--- | :--- |
| **Target Platform** | **Google Antigravity Android Only** |
| **Repository** | `https://github.com/AnataSim/Android-Antigravity-Live-Compiler` |
| **Binary Name** | `agv-viz` (Pure Rust, **0 external crates**, ~600 KB release binary) |
| **Antigravity Skill** | `/compile` (`.agents/skills/compile/SKILL.md`) |
| **Supported Stacks (Auto-Detected)** | **Rust** (`cargo`), **TypeScript/TSX/Vue/Svelte/Astro/Next/Nuxt** (`npm`/`tsc`), **JavaScript/HTML**, **Go** (`go build`), **Python** (`compileall`), **C/C++** (`CMake`/`Make`), **Java/Kotlin** (`Gradle`/`Maven`), **Zig** (`zig build`), **C#/.NET** (`dotnet build`), **Dart/Flutter** (`dart`/`flutter web`), **PHP** (`php -l`), + **Universal `--cmd`** |
| **Control Plane Security** | **AES-256-GCM** Payload Encryption + **HMAC-SHA256** Anti-Replay Auth + Strict Path Jail |
| **License** | MIT |

---

## Key Features

- **Built for Antigravity Android**:
  - Uses lightweight `/__agv/state` polling instead of SSE streaming, eliminating streaming proxy warnings in the Android Preview pane.
  - One-tap **`Show Preview`** button opens the compiled web app full-screen (`/preview/`) with native Back-button navigation back to the compiler dashboard.
- **Auto-Discovered `/compile` Skill**:
  - Simply clone this repository (or copy `.agents/skills/compile/`), and Antigravity Android automatically discovers the `/compile` skill in your workspace.
- **Universal Multi-Language Live Compiler (13+ Languages & Frameworks)**:
  - Auto-detects project manifests and runs the right compiler for **Rust, TypeScript/TSX, Vue, Svelte, Astro, Next.js, Nuxt, Go, Python, C/C++ (CMake/Make), Java/Kotlin (Gradle/Maven), Zig, C#/.NET, Dart/Flutter, and PHP**, plus `--cmd` for any custom toolchain.
  - Universal diagnostic parser extracts structured errors and warnings (`file:line:col`) from Cargo JSON, TypeScript/C#/MSBuild, GCC/Clang/Zig/Java/Swift, Go, Python, and PHP.
  - Supports multi-framework web output directories (`dist/`, `build/`, `out/`, `build/web/`, `.output/public/`, `public/`).
  - **Auto Full-Stack Proxy & Companion Backend**: Automatically reads `server.proxy` from `vite.config.*` / `package.json` and starts sibling Rust/Node backends.
- **Zero-Trust Security Architecture**:
  - **AES-256-GCM** payload encryption with request-bound AAD (`agv-viz-v1|<METHOD>|<PATH>|<REQ_NONCE>|<TS>`) and WebCrypto decryption in the dashboard.
  - **HMAC-SHA256** request authentication with ±30s anti-replay window, single-use nonces, and volatile RAM key zeroization.
  - **Anti-Conversation-Exfiltration & Strict Sandbox**: Hard-blocks `.gemini`, `transcript.jsonl`, `/opt/antigravity/tokens`, `.env*`, `.ssh`, private keys, SQLite DBs, symlink escapes, DNS rebinding, HTTP request smuggling, and SSRF.
- **Antigravity MCP Server**: Includes `agv-viz mcp` (JSON-RPC 2.0 over stdio) with `get_project_status`, `run_compiler`, `get_diagnostics`, and `get_build_logs`.

---

## Installation & Usage

### 1. Automatic Workspace Discovery (Clone & Go)
```bash
git clone https://github.com/AnataSim/Android-Antigravity-Live-Compiler.git
```
Because this repository includes [`.agents/skills/compile/SKILL.md`](./.agents/skills/compile/SKILL.md), Antigravity Android automatically detects the `/compile` skill.

### 2. Install Globally Across All Conversations
```bash
git clone https://github.com/AnataSim/Android-Antigravity-Live-Compiler.git
cd Android-Antigravity-Live-Compiler
chmod +x install.sh
./install.sh
```
Once installed, type **`/compile`** in any Antigravity Android conversation.

### 3. Manual CLI Usage
```bash
# Run cryptographic & security tests and build release binary
cargo test && cargo build --release

# Start the live compiler visualizer
./target/release/agv-viz dev --project /path/to/project --port 4747

# Start a full-stack project with custom proxy & backend
./target/release/agv-viz dev --project ./frontend --port 4747 \
  --proxy /api=http://127.0.0.1:3001 \
  --backend "./backend/target/release/api-server"
```

### 4. Antigravity MCP Configuration (`mcp_config.json`)
```json
{
  "mcpServers": {
    "agv-viz": {
      "command": "/path/to/agv-viz",
      "args": ["mcp", "--project", "."]
    }
  }
}
```

---

## Repository Structure

```text
Android-Antigravity-Live-Compiler/
├── .agents/
│   └── skills/
│       └── compile/
│           ├── SKILL.md                  # Antigravity Android auto-discovered /compile skill
│           └── scripts/
│               └── ensure-agv-viz.sh     # Portable auto-builder script
├── src/
│   ├── main.rs                           # CLI (dev / mcp) & loopback/path enforcement
│   ├── crypto.rs                         # Pure Rust AES-256-GCM, SHA-256, HMAC-SHA256, CSPRNG
│   ├── security.rs                       # HMAC anti-replay, path jail, SSRF & DNS-rebinding guards
│   ├── server.rs                         # Hardened HTTP/1.1 + Encrypted Control Plane + Reverse Proxy
│   ├── compiler.rs                       # Universal 13+ language runner, diagnostics parser & backend
│   ├── state.rs                          # Project & Vite proxy detector + sandboxed file scanner
│   ├── watcher.rs                        # Sandboxed native file watcher
│   ├── mcp.rs                            # MCP JSON-RPC 2.0 stdio server
│   ├── json.rs                           # Depth-limited zero-dependency JSON parser/serializer
│   └── ui/
│       └── index.html                    # Mobile-first WebCrypto AES-256-GCM + HMAC-SHA256 Dashboard
├── Cargo.toml
├── install.sh                            # Global Antigravity skill installer
├── SECURITY.md                           # Threat model & cryptographic specification
├── LICENSE
└── README.md
```

---

## Security

See [`SECURITY.md`](./SECURITY.md) for the full threat model, **AES-256-GCM** + **HMAC-SHA256** protocol specification, and anti-conversation-exfiltration controls.
