use crate::error::ApiError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use worker::*;

type HmacSha256 = Hmac<Sha256>;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn now_ms() -> i64 {
    js_sys::Date::now() as i64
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
    let _ = getrandom::getrandom(&mut rand);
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

pub fn sha256_bytes(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Validates lower-case 64-char hex SHA-256 string.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| (b'0'..=b'9').contains(&b) || (b'a'..=b'f').contains(&b))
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
