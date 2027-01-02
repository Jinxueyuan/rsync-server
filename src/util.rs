use crate::error::{ApiError, ApiResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use worker::*;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Structured one-line JSON event log (Workers Logs / `wrangler tail`).
/// Callers must not include PII (emails, IPs, tokens) in fields.
pub fn log_event(event: &str, fields: serde_json::Value) {
    console_log!(
        "{}",
        serde_json::json!({ "event": event, "fields": fields }).to_string()
    );
}

pub fn now_ms() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Host fallback so unit tests can run outside the Workers runtime.
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Generates a 26-character Crockford Base32 ULID (48-bit ms timestamp + 80-bit randomness).
pub fn ulid() -> String {
    let ts = now_ms() as u64;
    let mut bytes = [0u8; 16];
    bytes[0] = ((ts >> 40) & 0xff) as u8;
    bytes[1] = ((ts >> 32) & 0xff) as u8;
    bytes[2] = ((ts >> 24) & 0xff) as u8;
    bytes[3] = ((ts >> 16) & 0xff) as u8;
    bytes[4] = ((ts >> 8) & 0xff) as u8;
    bytes[5] = (ts & 0xff) as u8;
    let mut rand = [0u8; 10];
    getrandom::getrandom(&mut rand).expect("csprng failure");
    bytes[6..].copy_from_slice(&rand);

    let mut out = String::with_capacity(26);
    // Encode 128 bits as 26 * 5 bits (first char only carries 3 bits of data).
    let mut value: u128 = 0;
    for b in bytes {
        value = (value << 8) | (b as u128);
    }
    for i in (0..26).rev() {
        let idx = ((value >> (i * 5)) & 0x1f) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

pub fn new_id(prefix: &str) -> String {
    format!("{}_{}", prefix, ulid())
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).expect("csprng failure");
    buf
}

pub fn b64u_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub fn b64u_decode(input: &str) -> Result<Vec<u8>, ApiError> {
    if input.contains('=') || input.contains('+') || input.contains('/') {
        return Err(ApiError::bad_request("invalid base64url encoding"));
    }
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| ApiError::bad_request("invalid base64url encoding"))
}

pub fn is_valid_b64u(input: &str) -> bool {
    !input.is_empty() && b64u_decode(input).is_ok()
}

pub fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

/// Validates lower-case 64-char hex SHA-256 string.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn validate_id(s: &str, prefix: &str) -> bool {
    let expected = format!("{}_", prefix);
    if !s.starts_with(&expected) {
        return false;
    }
    let ulid_part = &s[expected.len()..];
    ulid_part.len() == 26 && ulid_part.bytes().all(|b| CROCKFORD.contains(&b))
}

pub fn validate_email(email: &str) -> bool {
    if email.len() > 254 || email.len() < 3 {
        return false;
    }
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or("");
    let domain = parts.next().unwrap_or("");
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && parts.next().is_none()
        && !email.contains(' ')
}

pub fn validate_platform(platform: &str) -> bool {
    matches!(platform, "android" | "windows" | "web")
}

/// Parses a Cookie header into key/value pairs.
pub fn parse_cookies(header: &str) -> Vec<(String, String)> {
    header
        .split(';')
        .filter_map(|pair| {
            let mut it = pair.trim().splitn(2, '=');
            let k = it.next()?.trim();
            let v = it.next()?.trim();
            if k.is_empty() {
                None
            } else {
                Some((k.to_string(), v.to_string()))
            }
        })
        .collect()
}

pub fn get_cookie(req: &Request, name: &str) -> Option<String> {
    let raw = req.headers().get("Cookie").ok()??;
    parse_cookies(&raw)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// Read a request body with a hard cap, aborting as soon as the cap is
/// exceeded instead of buffering the whole (possibly chunked) body first.
pub async fn read_body_limited(req: &mut Request, max_bytes: usize) -> ApiResult<Vec<u8>> {
    use futures_util::StreamExt;
    if let Ok(Some(cl)) = req.headers().get("Content-Length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            if n > max_bytes {
                return Err(ApiError::bad_request("request body too large"));
            }
        }
    }
    let mut stream = req
        .stream()
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk =
            chunk.map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
        if buf.len() + chunk.len() > max_bytes {
            return Err(ApiError::bad_request("request body too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Normalize a client IP for rate-limit bucketing: IPv6 addresses are
/// truncated to their /64 prefix so address rotation inside one allocation
/// cannot bypass per-IP limits.
pub fn normalize_ip_for_limit(ip: &str) -> String {
    use std::net::IpAddr;
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("v6:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Ok(IpAddr::V4(v4)) => format!("v4:{v4}"),
        Err(_) => ip.trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64u_roundtrip_and_strictness() {
        for data in [&b""[..], b"a", b"hello world", &[0xff, 0x00, 0xfe][..]] {
            let enc = b64u_encode(data);
            assert!(!enc.contains(['=', '+', '/']));
            assert_eq!(b64u_decode(&enc).unwrap(), data);
        }
        assert!(b64u_decode("aGVsbG8=").is_err(), "padding rejected");
        assert!(b64u_decode("a+b/").is_err(), "standard alphabet rejected");
        assert!(b64u_decode("!!!").is_err());
        assert!(is_valid_b64u("aGVsbG8"));
        assert!(!is_valid_b64u(""));
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_hex_validation() {
        assert!(is_sha256_hex(&sha256_hex(b"x")));
        assert!(!is_sha256_hex(&sha256_hex(b"x").to_uppercase()));
        assert!(!is_sha256_hex("abc"));
        assert!(!is_sha256_hex(&"g".repeat(64)));
    }

    #[test]
    fn id_validation() {
        let id = new_id("vlt");
        assert!(id.starts_with("vlt_"));
        assert!(validate_id(&id, "vlt"));
        assert!(!validate_id(&id, "usr"));
        assert!(!validate_id("vlt_short", "vlt"));
        assert!(
            !validate_id(&format!("vlt_{}", "I".repeat(26)), "vlt"),
            "I not in Crockford"
        );
        assert_ne!(new_id("vlt"), new_id("vlt"));
    }

    #[test]
    fn email_and_platform_validation() {
        assert!(validate_email("a@b.co"));
        assert!(!validate_email("a@b"));
        assert!(!validate_email("a@@b.co"));
        assert!(!validate_email("a b@c.co"));
        assert!(!validate_email("@b.co"));
        assert!(validate_platform("web"));
        assert!(!validate_platform("ios"));
    }

    #[test]
    fn ip_normalization() {
        assert_eq!(
            normalize_ip_for_limit("2001:db8:1:2:3:4:5:6"),
            normalize_ip_for_limit("2001:db8:1:2:ffff::1")
        );
        assert_ne!(
            normalize_ip_for_limit("2001:db8:1:3::1"),
            normalize_ip_for_limit("2001:db8:1:2::1")
        );
        assert_eq!(normalize_ip_for_limit("203.0.113.7"), "v4:203.0.113.7");
    }

    #[test]
    fn cookie_parsing() {
        let cookies =
            parse_cookies("access_token=abc; refresh_token=def=ghi; empty=; =novalue; lone");
        assert_eq!(
            cookies,
            vec![
                ("access_token".to_string(), "abc".to_string()),
                ("refresh_token".to_string(), "def=ghi".to_string()),
                ("empty".to_string(), "".to_string()),
            ]
        );
        assert!(parse_cookies("").is_empty());
    }
}
