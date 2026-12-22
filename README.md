# Android Antigravity Live Compiler (`agv-viz` & `/compile` Skill)

[![Language: Rust](https://img.shields.io/badge/Rust-Native%20Zero--Deps-orange.svg)](https://www.rust-lang.org/)
[![Security: AES-256-GCM + HMAC-SHA256](https://img.shields.io/badge/Security-AES--256--GCM%20%2B%20HMAC--SHA256-blueviolet.svg)](./SECURITY.md)
[![Antigravity Skill: /compile](https://img.shields.io/badge/Antigravity%20Skill-%2Fcompile-58a6ff.svg)](./.agents/skills/compile/SKILL.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

> **Native Rust live compiler visualizer, full-stack loopback reverse proxy, MCP server, and auto-discovered `/compile` Skill for Google Antigravity (Android, Web, & Desktop).**

---

## Metadata

| Field | Value |
| :--- | :--- |
| **Repository** | `https://github.com/AnataSim/Android-Antigravity-Live-Compiler` |
| **Binary Name** | `agv-viz` (Pure Rust, **0 external crates**, ~600 KB release binary) |
| **Antigravity Skill** | `/compile` (`.agents/skills/compile/SKILL.md`) |
| **Supported Stacks (Auto-Detected)** | **Rust** (`cargo`), **TypeScript/TSX/Vue/Svelte/Astro/Next/Nuxt** (`npm`/`tsc`), **JavaScript/HTML**, **Go** (`go build`), **Python** (`compileall`), **C/C++** (`CMake`/`Make`), **Java/Kotlin** (`Gradle`/`Maven`), **Zig** (`zig build`), **C#/.NET** (`dotnet build`), **Dart/Flutter** (`dart`/`flutter web`), **PHP** (`php -l`), + **Universal `--cmd`** |
| **Control Plane Security** | **AES-256-GCM** Payload Encryption + **HMAC-SHA256** Anti-Replay Request Auth + Strict Path Jail |
| **License** | MIT |

---

## Fitur Utama

- **Auto-Discovery Skill `/compile`**: Cukup clone repo ini (atau salin `.agents/skills/compile/`), Antigravity otomatis mengenali skill `/compile` di workspace kamu.
- **Universal Multi-Language Live Compiler (13+ Bahasa & Framework)**:
  - Auto-deteksi manifest & menjalankan kompiler otomatis untuk **Rust, TypeScript/TSX, Vue, Svelte, Astro, Next.js, Nuxt, Go, Python, C/C++ (CMake/Make), Java/Kotlin (Gradle/Maven), Zig, C#/.NET, Dart/Flutter, dan PHP**, plus flag `--cmd` untuk bahasa apa pun.
  - Parser diagnostik universal yang membaca error & warning dari Cargo JSON, TypeScript/C#/MSBuild, GCC/Clang/Zig/Java/Swift, Go, Python, dan PHP.
  - Tombol **`Show Preview`** membuka tampilan aplikasi web asli secara penuh (`/preview/`) mendukung `dist/`, `build/`, `out/`, `build/web/`, `.output/public/`, dan `public/`.
  - **Auto-Detect Full-Stack Proxy & Backend**: Otomatis membaca `server.proxy` di `vite.config.ts` / `package.json` dan menyalakan companion backend lokal.
- **Keamanan Super Tinggi (Zero-Trust)**:
  - **AES-256-GCM** enkripsi payload untuk semua telemetri `/__agv/*` dengan WebCrypto decryption di browser.
  - **HMAC-SHA256** autentikasi request + proteksi anti-replay (±30s window & single-use nonce).
  - **Anti-Conversation-Exfiltration**: Memblokir keras akses ke `.gemini`, `transcript.jsonl`, `/opt/antigravity/tokens`, `.env`, `.ssh`, symlink escape, DNS rebinding, dan SSRF.
- **Antigravity MCP Server**: Mendukung mode `agv-viz mcp` (JSON-RPC 2.0 over stdio) dengan tools `get_project_status`, `run_compiler`, `get_diagnostics`, dan `get_build_logs`.

---

## Instalasi & Cara Pakai

### 1. Otomatis di Workspace (Cukup Clone)
```bash
git clone https://github.com/AnataSim/Android-Antigravity-Live-Compiler.git
```
Karena repo ini menyertakan [`.agents/skills/compile/SKILL.md`](./.agents/skills/compile/SKILL.md), Antigravity akan langsung menemukan skill `/compile` secara otomatis!

### 2. Pasang Global untuk Seluruh Konversasi Antigravity
```bash
git clone https://github.com/AnataSim/Android-Antigravity-Live-Compiler.git
cd Android-Antigravity-Live-Compiler
chmod +x install.sh
./install.sh
```
Setelah itu kamu tinggal mengetik **`/compile`** di konversasi Antigravity mana saja.

### 3. Menjalankan CLI `agv-viz` Secara Manual
```bash
# Build release binary & jalankan unit test kriptografi
cargo test && cargo build --release

# Jalankan Live Compiler Visualizer
./target/release/agv-viz dev --project /path/to/project --port 4747

# Jalankan proyek Full-Stack dengan proxy & backend kustom
./target/release/agv-viz dev --project ./frontend --port 4747 \
  --proxy /api=http://127.0.0.1:3001 \
  --backend "./backend/target/release/api-server"
```

### 4. Konfigurasi MCP Antigravity (`mcp_config.json`)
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

## Struktur Repositori

```text
Android-Antigravity-Live-Compiler/
├── .agents/
│   └── skills/
│       └── compile/
│           ├── SKILL.md                  # Antigravity auto-discovered /compile skill
│           └── scripts/
│               └── ensure-agv-viz.sh     # Portable auto-builder script
├── src/
│   ├── main.rs                           # CLI (dev / mcp) & loopback/path enforcement
│   ├── crypto.rs                         # Pure Rust AES-256-GCM, SHA-256, HMAC-SHA256, CSPRNG
│   ├── security.rs                       # HMAC anti-replay, path jail, SSRF & DNS-rebinding guards
│   ├── server.rs                         # Hardened HTTP/1.1 + Encrypted Control Plane + Reverse Proxy
│   ├── compiler.rs                       # Rust/TS/Web runner, diagnostics parser & companion backend
│   ├── state.rs                          # Project & Vite proxy detector + file scanner
│   ├── watcher.rs                        # Sandboxed native file watcher
│   ├── mcp.rs                            # MCP JSON-RPC 2.0 stdio server
│   ├── json.rs                           # Zero-dependency JSON parser/serializer
│   └── ui/
│       └── index.html                    # WebCrypto AES-256-GCM + HMAC-SHA256 Live Dashboard
├── Cargo.toml
├── install.sh                            # Global Antigravity skill installer
├── SECURITY.md                           # Threat model & cryptographic specification
├── LICENSE
└── README.md
```

---

## Keamanan

Lihat [`SECURITY.md`](./SECURITY.md) untuk detail lengkap mengenai implementasi kriptografi **AES-256-GCM**, **HMAC-SHA256**, dan perlindungan anti-ekfiltrasi konversasi.
