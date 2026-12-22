# Contributing to Android Antigravity Live Compiler (`agv-viz`)

Thank you for considering contributing to **Android Antigravity Live Compiler**!

## Development Setup

`agv-viz` is written in **100% pure Rust (`std` only, zero external crates)**. You only need a standard Rust toolchain (`rustc` + `cargo`).

```bash
git clone https://github.com/AnataSim/Android-Antigravity-Live-Compiler.git
cd Android-Antigravity-Live-Compiler
cargo test
cargo build --release
```

## Contribution Guidelines

1. **Zero External Dependencies**: Keep `Cargo.toml` free of external crates so `agv-viz` compiles fast and offline in any Antigravity Android VM.
2. **Security First**: Any change touching HTTP parsing, static file serving, reverse proxy, cryptography, or MCP command handling must maintain all zero-trust guarantees documented in [`SECURITY.md`](./SECURITY.md).
3. **Tests Required**: Add unit tests (`cargo test`) for any new language parser, security check, or bug fix.
4. **Zero Warnings**: Ensure `cargo test` and `cargo build --release` produce zero compiler warnings.

## Pull Request Process

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Commit your changes with clear, descriptive commit messages.
3. Run `cargo test && cargo build --release` locally.
4. Open a Pull Request describing what changed and why.

## Reporting Security Vulnerabilities

Please do **not** open a public issue for security vulnerabilities. Report them privately to the maintainer or via GitHub Security Advisories.
