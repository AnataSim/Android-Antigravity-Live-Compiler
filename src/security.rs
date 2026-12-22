use crate::crypto::{aes256_gcm_encrypt, base64_encode, ct_eq, hex_decode, hex_encode, hmac_sha256, random_bytes, sha256};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum clock skew allowed for HMAC-authenticated requests (seconds).
const MAX_CLOCK_SKEW_SECS: i64 = 30;
/// Maximum entries kept in the anti-replay nonce cache.
const MAX_NONCE_CACHE: usize = 2048;

/// Holds ephemeral in-memory session keys for AES-256-GCM encryption & HMAC-SHA256 authentication.
/// Keys are generated fresh from `/dev/urandom` on every server start and NEVER written to disk.
pub struct SecurityContext {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
    seen_nonces: Mutex<HashMap<String, i64>>,
}

impl SecurityContext {
    pub fn new() -> Result<Self, String> {
        let enc_key = random_bytes::<32>()?;
        let mac_key = random_bytes::<32>()?;
        Ok(Self {
            enc_key,
            mac_key,
            seen_nonces: Mutex::new(HashMap::new()),
        })
    }

    pub fn enc_key_hex(&self) -> String {
        hex_encode(&self.enc_key)
    }

    pub fn mac_key_hex(&self) -> String {
        hex_encode(&self.mac_key)
    }

    /// Verifies HMAC-SHA256 request authentication with anti-replay timestamp & nonce checks.
    ///
    /// Canonical string signed by client:
    /// `METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + HEX(SHA256(BODY))`
    pub fn verify_hmac_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(), &'static str> {
        let ts_str = find_header(headers, "x-agv-timestamp").ok_or("Missing X-AGV-Timestamp")?;
        let nonce = find_header(headers, "x-agv-nonce").ok_or("Missing X-AGV-Nonce")?;
        let sig_hex = find_header(headers, "x-agv-signature").ok_or("Missing X-AGV-Signature")?;

        if nonce.len() < 16 || nonce.len() > 128 {
            return Err("Invalid nonce length");
        }

        let ts: i64 = ts_str.parse().map_err(|_| "Invalid timestamp")?;
        let now = now_secs();
        if (now - ts).abs() > MAX_CLOCK_SKEW_SECS {
            return Err("Request timestamp expired (anti-replay)");
        }

        let provided_sig = hex_decode(sig_hex).ok_or("Malformed signature hex")?;
        if provided_sig.len() != 32 {
            return Err("Invalid signature length");
        }

        let body_hash = hex_encode(&sha256(body));
        let canonical = format!("{}\n{}\n{}\n{}\n{}", method, path, ts_str, nonce, body_hash);
        let expected_sig = hmac_sha256(&self.mac_key, canonical.as_bytes());

        if !ct_eq(&expected_sig, &provided_sig) {
            return Err("Invalid HMAC-SHA256 signature");
        }

        // Anti-replay nonce check (only record after signature is verified)
        let mut cache = self.seen_nonces.lock().unwrap();
        if cache.contains_key(nonce) {
            return Err("Replay attack detected (duplicate nonce)");
        }
        if cache.len() >= MAX_NONCE_CACHE {
            cache.retain(|_, &mut t| (now - t).abs() <= MAX_CLOCK_SKEW_SECS);
        }
        cache.insert(nonce.to_string(), ts);
        Ok(())
    }

    /// Encrypts a JSON payload using AES-256-GCM with a fresh 96-bit CSPRNG nonce and AAD.
    /// Returns a JSON envelope: `{"v":1,"alg":"AES-256-GCM","iv":"...","ct":"...","tag":"...","ts":...}`
    pub fn encrypt_json_envelope(&self, path: &str, plaintext_json: &str) -> Result<String, String> {
        let iv = random_bytes::<12>()?;
        let ts = now_secs();
        let aad = format!("agv-viz-v1|{}|{}", path, ts);
        let (ct, tag) = aes256_gcm_encrypt(&self.enc_key, &iv, aad.as_bytes(), plaintext_json.as_bytes());

        Ok(format!(
            "{{\"v\":1,\"alg\":\"AES-256-GCM\",\"iv\":\"{}\",\"ct\":\"{}\",\"tag\":\"{}\",\"ts\":{}}}",
            hex_encode(&iv),
            base64_encode(&ct),
            hex_encode(&tag),
            ts
        ))
    }
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ============================================================================
// Zero-Trust Path Jail & Anti-Conversation-Exfiltration Guards
// ============================================================================

/// Segments and system paths that `agv-viz` must NEVER read, serve, watch, or target.
/// Prevents leaking Antigravity conversations, transcripts, OAuth tokens, or OS secrets.
const BLOCKED_PATH_SEGMENTS: &[&str] = &[
    ".gemini",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".git",
    "transcript.jsonl",
    "transcript_full.jsonl",
    ".system_generated",
];

const BLOCKED_ABS_PREFIXES: &[&str] = &[
    "/opt/antigravity/tokens",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/var/run",
];

/// Returns true if the path touches any sensitive Antigravity conversation, token, or OS secret location.
pub fn is_sensitive_path(path: &Path) -> bool {
    let lossy = path.to_string_lossy();
    for prefix in BLOCKED_ABS_PREFIXES {
        if lossy == *prefix || lossy.starts_with(&format!("{}/", prefix)) {
            return true;
        }
    }
    for comp in path.components() {
        if let Component::Normal(os) = comp {
            let name = os.to_string_lossy();
            if BLOCKED_PATH_SEGMENTS.iter().any(|&b| name.eq_ignore_ascii_case(b)) {
                return true;
            }
            if name.starts_with(".env") && name != ".env.example" {
                return true;
            }
        }
    }
    false
}

/// Validates that the target `--project` directory is safe and does not point to sensitive data.
pub fn validate_project_dir(dir: &Path) -> Result<PathBuf, String> {
    let canonical = std::fs::canonicalize(dir)
        .map_err(|e| format!("Invalid project directory '{}': {}", dir.display(), e))?;
    if !canonical.is_dir() {
        return Err(format!("Project path '{}' is not a directory", canonical.display()));
    }
    if is_sensitive_path(&canonical) {
        return Err(format!(
            "SECURITY BLOCK: Refusing to operate on sensitive directory '{}'",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Safely resolves a candidate file path under `canonical_root`, blocking symlink escapes,
/// path traversal (`..`), and any sensitive/secret files.
pub fn safe_resolve_under_root(canonical_root: &Path, candidate: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(candidate).ok()?;
    if !resolved.is_file() {
        return None;
    }
    if !resolved.starts_with(canonical_root) {
        return None;
    }
    if is_sensitive_path(&resolved) {
        return None;
    }
    Some(resolved)
}

/// Validates HTTP `Host` header to prevent DNS rebinding attacks.
pub fn is_allowed_host_header(headers: &[(String, String)], port: u16) -> bool {
    let Some(host) = find_header(headers, "host") else {
        return true; // HTTP/1.0 or local test client without Host
    };
    let h = host.trim().to_ascii_lowercase();
    let allowed = [
        format!("localhost:{}", port),
        format!("127.0.0.1:{}", port),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ];
    allowed.iter().any(|a| a == &h)
}

/// Strictly enforces loopback-only proxy targets to prevent SSRF (blocks cloud metadata & external hosts).
pub fn is_safe_loopback_target(host_port: &str) -> bool {
    let Some((host, port_str)) = host_port.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port < 1024 {
        return false;
    }
    matches!(host, "127.0.0.1" | "localhost")
}

/// Validates MCP-supplied custom compiler commands to prevent conversation/token exfiltration.
pub fn is_safe_mcp_command(cmd: &str) -> Result<(), &'static str> {
    let lower = cmd.to_ascii_lowercase();
    let forbidden = [
        ".gemini",
        "transcript",
        "/opt/antigravity/tokens",
        "/etc/passwd",
        "/etc/shadow",
        ".ssh",
        "curl ",
        "wget ",
        "nc ",
        "netcat",
        "bash -i",
        "/dev/tcp",
    ];
    for f in forbidden {
        if lower.contains(f) {
            return Err("SECURITY BLOCK: Command references restricted path or network exfiltration tool");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sensitive_paths_blocked() {
        assert!(is_sensitive_path(Path::new("/home/antigravity/.gemini/jetski/brain/foo/transcript.jsonl")));
        assert!(is_sensitive_path(Path::new("/opt/antigravity/tokens/github/access_token")));
        assert!(is_sensitive_path(Path::new("/home/antigravity/app/.env")));
        assert!(is_sensitive_path(Path::new("/home/antigravity/app/.env.local")));
        assert!(!is_sensitive_path(Path::new("/home/antigravity/app/.env.example")));
        assert!(!is_sensitive_path(Path::new("/home/antigravity/app/src/main.rs")));
    }

    #[test]
    fn test_ssrf_loopback_guard() {
        assert!(is_safe_loopback_target("127.0.0.1:3001"));
        assert!(is_safe_loopback_target("localhost:8080"));
        assert!(!is_safe_loopback_target("169.254.169.254:80"));
        assert!(!is_safe_loopback_target("10.0.0.1:3001"));
        assert!(!is_safe_loopback_target("example.com:443"));
        assert!(!is_safe_loopback_target("127.0.0.1:22"));
    }

    #[test]
    fn test_hmac_auth_and_anti_replay() {
        let ctx = SecurityContext::new().unwrap();
        let ts = now_secs().to_string();
        let nonce = "a1b2c3d4e5f60708192a3b4c5d6e7f80";
        let body = b"";
        let body_hash = hex_encode(&sha256(body));
        let canonical = format!("GET\n/__agv/state\n{}\n{}\n{}", ts, nonce, body_hash);
        let sig = hex_encode(&hmac_sha256(&ctx.mac_key, canonical.as_bytes()));

        let headers = vec![
            ("X-AGV-Timestamp".to_string(), ts),
            ("X-AGV-Nonce".to_string(), nonce.to_string()),
            ("X-AGV-Signature".to_string(), sig),
        ];

        assert!(ctx.verify_hmac_request("GET", "/__agv/state", &headers, body).is_ok());
        // Replay with identical nonce must be rejected!
        assert!(ctx.verify_hmac_request("GET", "/__agv/state", &headers, body).is_err());
    }
}
