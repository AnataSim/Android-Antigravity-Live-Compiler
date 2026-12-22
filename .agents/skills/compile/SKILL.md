---
name: compile
description: Android-Only universal live compiler visualizer for Google Antigravity Android (Rust, TypeScript/TSX, Vue, Svelte, Astro, Go, Python, C/C++ CMake/Make, Java/Kotlin Gradle/Maven, Zig, C#/.NET, Dart/Flutter, PHP, & custom --cmd) with AES-256-GCM encryption, HMAC-SHA256 auth, and loopback reverse proxy.
---

# `/compile` — Android-Only Universal Secure Antigravity Live Compiler (`agv-viz`)

Gunakan skill ini khusus untuk **Google Antigravity Android** saat user memanggil `/compile`, meminta kompilasi proyek bahasa/framework apa pun (Rust, React TSX, Vue, Svelte, Astro, Next.js/Nuxt, Go, Python, C/C++, Java/Kotlin, Zig, C#/.NET, Dart/Flutter, PHP, atau perintah kustom `--cmd`), memantau error/warning kompiler secara live, atau membuka preview aplikasi web/full-stack di Antigravity Android Preview. (Untuk Desktop/Web Antigravity, user dapat menjalankan perintah compiler langsung di terminal.)

## 1. Pastikan Binary `agv-viz` Tersedia (Otomatis di Konversasi / VM Mana Saja)
Cari binary di urutan berikut:
1. `/home/antigravity/agv-viz/target/release/agv-viz`
2. `./target/release/agv-viz` (di root repo jika user baru saja clone)

Jika belum ada, jalankan script bootstrap:
```bash
bash .agents/skills/compile/scripts/ensure-agv-viz.sh
```
atau jika terpasang global:
```bash
bash ~/.gemini/skills/compile/scripts/ensure-agv-viz.sh
```

## 2. Arsitektur Keamanan Tingkat Tinggi (Zero-Trust)
- **AES-256-GCM Payload Encryption**: Semua payload telemetri pada `/__agv/*` dienkripsi menggunakan AES-256-GCM (NIST SP 800-38D) dengan kunci sesi ephemeral 256-bit in-memory (tidak pernah ditulis ke disk) dan 96-bit CSPRNG nonce unik per respons.
- **HMAC-SHA256 Request Authentication + Anti-Replay**: Setiap request `/__agv/*` wajib menandatangani `METHOD + PATH + TIMESTAMP + NONCE + SHA256(BODY)` dengan HMAC-SHA256 constant-time, jendela anti-replay ±30 detik, dan cache nonce sekali pakai.
- **Anti-Conversation-Exfiltration & Path Jail**: Secara keras menolak akses/serving/watching ke `.gemini`, `transcript.jsonl`, `/opt/antigravity/tokens`, `.ssh`, `.env`, `.git`, dan symlink escape di luar root proyek.
- **DNS-Rebinding & SSRF Protection**: Hanya mengizinkan `Host: localhost` / `127.0.0.1`, binding loopback-only, dan reverse proxy hanya ke target loopback port ≥ 1024.

## 3. Alur Wajib Agent Saat `/compile` Dipanggil
1. **Hentikan instance lama** di port `4747` (jika ada) agar port tidak bentrok.
2. **Identifikasi proyek**:
   - Proyek tunggal (Rust / Web / Vite TSX): `--project <PROJECT_DIR>`
   - Proyek Full-Stack (`frontend/` + `backend/`): arahkan ke root monorepo atau `<FRONTEND_DIR>` (aturan proxy Vite/package.json dan companion backend terdeteksi otomatis; bisa juga override lewat `--backend "<CMD>"` dan `--proxy /api=http://127.0.0.1:<PORT>`).
3. **Jalankan `agv-viz dev` sebagai daemon (`IsDaemon: true`)**:
   ```bash
   agv-viz dev --project <PROJECT_DIR> --port 4747
   ```
4. **Verifikasi kesehatan build** lewat endpoint zero-leak `/__agv/health`:
   ```bash
   curl -s http://127.0.0.1:4747/__agv/health
   ```
   *(Catatan: `/__agv/state`, `/__agv/build`, dan `/__agv/watch/toggle` dilindungi HMAC-SHA256 + AES-256-GCM sehingga hanya dapat diakses oleh Dashboard WebCrypto sesi aktif atau melalui mode `agv-viz mcp`).*
5. **Tampilkan Kartu Preview URL (`.url.json`)** dengan `UserFacing: true` mengarah ke `http://localhost:4747` agar user bisa langsung melihat dashboard terenkripsi dan klik tombol **`Show Preview`**.
6. **Laporkan ringkasan** status build, jumlah error/warning, durasi, dan status proxy/backend.
