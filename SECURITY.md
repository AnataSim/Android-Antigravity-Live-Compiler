# Security Policy & Cryptographic Architecture

`Android-Antigravity-Live-Compiler` (`agv-viz`) implements a **zero-trust, defense-in-depth** architecture hardened against unauthorized telemetry access, cross-context key scraping, HTTP smuggling, memory/thread exhaustion DoS, SSRF, path traversal, command injection, and **Antigravity conversation / secret exfiltration**.

## Cryptographic Protections (Zero External Dependencies)

All cryptographic primitives are implemented directly in pure Rust (`src/crypto.rs`) and verified against official NIST & RFC test vectors via `cargo test`:

1. **AES-256-GCM Payload Encryption + Request-Bound AAD (NIST FIPS 197 + SP 800-38D)**
   - Every response from `/__agv/*` control endpoints is encrypted using a fresh **96-bit CSPRNG nonce** (`/dev/urandom`) and an ephemeral **256-bit in-memory session key** (never persisted to disk, never printed to logs).
   - **Request-Bound AAD**: Authenticated Encryption with Associated Data binds each ciphertext 1-to-1 to the exact client request (`agv-viz-v1|<METHOD>|<PATH>|<REQ_NONCE>|<TIMESTAMP>`) with a 128-bit GHASH authentication tag, preventing response replay or cross-request ciphertext swapping.
   - **Volatile Memory Zeroization**: Ephemeral session keys (`SecurityContext`) and expanded AES round keys (`Aes256`) are volatile-zeroized (`write_volatile` + `compiler_fence`) on `Drop`.

2. **HMAC-SHA256 Request Authentication + Anti-Replay & Rate Limit (NIST FIPS 180-4 + RFC 2104)**
   - Every request to `/__agv/state`, `/__agv/build`, and `/__agv/watch/toggle` must supply single-instance headers:
     - `X-AGV-Timestamp` (strict **±30-second clock-skew window**)
     - `X-AGV-Nonce` (strict alphanumeric/hex charset preventing AAD delimiter injection, tracked in a bounded single-use replay cache with `429` saturation rate-limiting)
     - `X-AGV-Signature` (`HMAC-SHA256(K_mac, METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY))`)
   - Signatures are compared in **constant time** (`ct_eq`) to prevent timing side-channel attacks.

## Isolation & Anti-Conversation-Exfiltration Controls (`src/security.rs` & `src/server.rs`)

| Threat Vector | Mitigation |
| :--- | :--- |
| **Reading other users' Antigravity conversations** | Hard-blocks `.gemini`, `.agents`, `transcript.jsonl`, `transcript_full.jsonl`, `.system_generated`, `/opt/antigravity/tokens`, broad system/home roots (`/`, `/home`, `$HOME`, `/tmp`, `/etc`), SSH/TLS private keys (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`), `.env*`, and SQLite DBs (`*.sqlite*`, `*.db`). |
| **Same-Origin Preview XSS Key Scraping (`fetch('/')`)** | Isolates `GET /` using browser-enforced Fetch Metadata (`Sec-Fetch-Dest: document`, `Sec-Fetch-Mode: navigate`) and `Referer` checks so untrusted scripts inside `/preview/` cannot fetch dashboard HTML to scrape session keys. |
| **Source-Tree Disclosure via `/preview/`** | When a compiled web output folder exists (`dist/`, `build/`, `out/`, `build/web/`, `.output/public/`), static preview serving is jailed strictly inside that output folder (+ `public/`). Raw-root fallback blocks backend/source/manifest files (`*.rs`, `*.go`, `*.py`, `*.php`, `Cargo.toml`, `package.json`, etc.). |
| **Path Traversal & Symlink Loops/Escapes** | Rejects `..`, `\`, null bytes, `%2e`, `%2f`, `%5c`, `%00`; file scanner & watcher use `symlink_metadata` (never following symlinks), and `serve_preview_file` enforces `fs::canonicalize(file).starts_with(canonical_project_root)`. |
| **HTTP Request Smuggling & DNS Rebinding** | Enforces origin-form URIs (`/` prefix, blocks `http://...` open-proxy), requires **exactly one** `Host` header (`localhost` / `127.0.0.1`), rejects `Transfer-Encoding` and duplicate `Content-Length`, and blocks CRLF header injection. |
| **Memory & Thread Exhaustion DoS** | Bounded HTTP line reader (`8 KiB`), `10 MiB` body cap (`413`), `50 MiB` preview file cap, `64`-connection concurrency guard (`503`), `64`-level JSON parser depth limit, `1 MiB` MCP stdin line cap, and bounded log/diagnostic ring buffers. |
| **SSRF & Header Leakage via Reverse Proxy** | Loopback-only target enforcement (`127.0.0.1` / `localhost`, port ≥ 1024); strips all RFC 7230 hop-by-hop headers and `X-AGV-*` credentials before forwarding. |
| **Command Injection (CLI / Companion Backend / MCP)** | Shell-quotes auto-detected paths; MCP `run_compiler` blocks all shell metacharacters (`; | & $ \` > < ( )`), inline eval flags (`-c`, `-e`, `--eval`, `-r`), and enforces a strict compiler executable allowlist. |
| **DOM XSS & Open Redirect in Dashboard** | Full HTML + attribute quote escaping (`& < > " '`), strict status/diagnostic level allowlisting, loopback-only `preview_url` validation, and `CSP` / `COOP` / `CORP` / `X-Frame-Options: DENY` headers. |

## Running Security Verification Tests

```bash
cargo test
```
