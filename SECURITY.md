# Security Policy & Cryptographic Architecture

`Android-Antigravity-Live-Compiler` (`agv-viz`) is designed with a **zero-trust, defense-in-depth** architecture specifically hardened to prevent abuse, unauthorized telemetry access, SSRF, path traversal, and **Antigravity conversation / secret exfiltration**.

## Cryptographic Protections (Zero External Dependencies)

All cryptographic primitives are implemented directly in pure Rust (`src/crypto.rs`) and verified against official NIST & RFC test vectors via `cargo test`:

1. **AES-256-GCM Payload Encryption (NIST FIPS 197 + SP 800-38D)**
   - Every response from `/__agv/*` control endpoints is encrypted using a fresh **96-bit CSPRNG nonce** (`/dev/urandom`) and an ephemeral **256-bit in-memory session key** (never persisted to disk, never printed to logs).
   - Authenticated Encryption with Associated Data (AEAD) binds each ciphertext to `agv-viz-v1|<PATH>|<TIMESTAMP>` with a 128-bit GHASH authentication tag.
   - The browser dashboard decrypts and verifies every payload natively via the WebCrypto API (`crypto.subtle`).

2. **HMAC-SHA256 Request Authentication + Anti-Replay (NIST FIPS 180-4 + RFC 2104)**
   - Every request to `/__agv/state`, `/__agv/build`, and `/__agv/watch/toggle` must supply:
     - `X-AGV-Timestamp` (strict **±30-second clock-skew window**)
     - `X-AGV-Nonce` (128-bit single-use CSPRNG nonce tracked in an in-memory replay cache)
     - `X-AGV-Signature` (`HMAC-SHA256(K_mac, METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY))`)
   - Signatures are compared in **constant time** (`ct_eq`) to prevent timing side-channel attacks.

## Isolation & Anti-Conversation-Exfiltration Controls (`src/security.rs`)

| Threat Vector | Mitigation |
| :--- | :--- |
| **Reading other users' Antigravity conversations** | Hard-blocks `.gemini`, `transcript.jsonl`, `transcript_full.jsonl`, `.system_generated`, and `/opt/antigravity/tokens` across CLI `--project`, file scanner, watcher, static preview server, and MCP `run_compiler`. |
| **Path Traversal & Symlink Escape** | Rejects `..`, null bytes, `%2e`/`%2f`, and strictly enforces `fs::canonicalize(file).starts_with(canonical_project_root)`. |
| **DNS Rebinding Attacks** | Strict `Host` header validation (`localhost` / `127.0.0.1` only). |
| **SSRF via Reverse Proxy** | Loopback-only enforcement (`127.0.0.1` / `localhost` with port ≥ 1024); blocks cloud metadata (`169.254.169.254`), RFC1918 LANs, and external hosts. |
| **Credential Leakage to Proxied Backends** | Strips all `X-AGV-*` headers before forwarding requests to user backends. |
| **Command Injection over HTTP** | `/__agv/build` never accepts shell commands from HTTP; it only re-triggers the startup-configured compiler. |
| **Clickjacking / XSS / MIME Sniffing** | Dashboard sets `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. |
| **Cross-Origin Unauthorized Control** | No wildcard CORS on `/__agv/*`; binding restricted strictly to loopback (`127.0.0.1` / `localhost`). |

## Running Security Verification Tests

```bash
cargo test
```
