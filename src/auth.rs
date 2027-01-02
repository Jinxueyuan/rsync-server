use crate::config::PBKDF2_ITERATIONS;
pub use crate::config::{ACCESS_TTL_SECONDS, REFRESH_TTL_SECONDS};
use crate::error::{ApiError, ApiResult};
use crate::util::*;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use worker::wasm_bindgen::JsValue;
use worker::*;

type HmacSha256 = Hmac<Sha256>;

pub fn env_str(env: &Env, key: &str, default: &str) -> String {
    env.var(key)
        .map(|v| v.to_string())
        .unwrap_or_else(|_| default.to_string())
}

pub fn env_i64(env: &Env, key: &str, default: i64) -> i64 {
    env_str(env, key, &default.to_string())
        .parse::<i64>()
        .unwrap_or(default)
}

/// Sync-token TTL, clamped so a misconfigured env cannot mint immortal or
/// stillborn tokens.
pub fn sync_token_ttl_seconds(env: &Env) -> i64 {
    env_i64(
        env,
        "SYNC_TOKEN_TTL_SECONDS",
        crate::config::DEFAULT_SYNC_TOKEN_TTL_SECONDS,
    )
    .clamp(30, 3600)
}

/// How long a WebSocket connection stays authenticated before the client
/// must reauthenticate; clamped to a sane range.
pub fn socket_auth_seconds(env: &Env) -> i64 {
    env_i64(
        env,
        "SOCKET_AUTH_SECONDS",
        crate::config::DEFAULT_SOCKET_AUTH_SECONDS,
    )
    .clamp(60, 86_400)
}

/// Fail closed: a missing, placeholder, or short JWT secret is a deployment
/// error, never a reason to fall back to a publicly known value.
pub fn jwt_secret(env: &Env) -> ApiResult<String> {
    let secret = env_str(env, "JWT_SECRET", "");
    if secret.len() < 32 || secret.starts_with("dev-secret") {
        return Err(ApiError::internal(
            "JWT_SECRET is not configured (set a random secret of at least 32 characters)",
        ));
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// PBKDF2-SHA256 via Workers native Web Crypto API
// ---------------------------------------------------------------------------

/// One WebCrypto PBKDF2 call. The Workers runtime rejects iteration
/// counts above 100,000 (local workerd does not enforce this, so the
/// failure only appears in production); callers chain rounds instead.
async fn subtle_derive_bits_once(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> ApiResult<Vec<u8>> {
    use js_sys::futures::JsFuture;
    use js_sys::{Array, Function, Object, Reflect, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue};

    let map_js = |_e: JsValue| ApiError::internal("web crypto operation failed");

    let global = js_sys::global();
    let crypto = Reflect::get(&global, &JsValue::from_str("crypto")).map_err(map_js)?;
    let subtle = Reflect::get(&crypto, &JsValue::from_str("subtle")).map_err(map_js)?;
    let import_key = Reflect::get(&subtle, &JsValue::from_str("importKey"))
        .map_err(map_js)?
        .dyn_into::<Function>()
        .map_err(|_| ApiError::internal("importKey missing"))?;
    let derive_bits = Reflect::get(&subtle, &JsValue::from_str("deriveBits"))
        .map_err(map_js)?
        .dyn_into::<Function>()
        .map_err(|_| ApiError::internal("deriveBits missing"))?;

    let key_alg = Object::new();
    Reflect::set(&key_alg, &"name".into(), &"PBKDF2".into()).map_err(map_js)?;
    let usages = Array::new();
    usages.push(&"deriveBits".into());
    let key_data = JsValue::from(Uint8Array::from(password));
    let promise = import_key
        .call5(
            &subtle,
            &JsValue::from_str("raw"),
            &key_data,
            &key_alg,
            &JsValue::FALSE,
            &usages,
        )
        .map_err(map_js)?;
    let key = JsFuture::from(
        promise
            .dyn_into::<js_sys::Promise>()
            .map_err(|_| ApiError::internal("importKey did not return promise"))?,
    )
    .await
    .map_err(map_js)?;

    let params = Object::new();
    Reflect::set(&params, &"name".into(), &"PBKDF2".into()).map_err(map_js)?;
    let salt_js = JsValue::from(Uint8Array::from(salt));
    Reflect::set(&params, &"salt".into(), &salt_js).map_err(map_js)?;
    Reflect::set(&params, &"iterations".into(), &JsValue::from(iterations)).map_err(map_js)?;
    Reflect::set(&params, &"hash".into(), &"SHA-256".into()).map_err(map_js)?;

    let promise = derive_bits
        .call3(&subtle, &params, &key, &JsValue::from(256u32))
        .map_err(map_js)?;
    let result = JsFuture::from(
        promise
            .dyn_into::<js_sys::Promise>()
            .map_err(|_| ApiError::internal("deriveBits did not return promise"))?,
    )
    .await
    .map_err(map_js)?;
    let bytes = Uint8Array::new(&result);
    Ok(bytes.to_vec())
}

/// PBKDF2-HMAC-SHA256 with `iterations` total work, chained in rounds
/// of at most 100,000 to stay under the Workers WebCrypto ceiling:
/// round n+1 uses round n's output as its password, same salt.
async fn subtle_derive_bits(password: &str, salt: &[u8], iterations: u32) -> ApiResult<Vec<u8>> {
    let mut input = password.as_bytes().to_vec();
    let mut remaining = iterations;
    loop {
        let round = remaining.min(100_000);
        input = subtle_derive_bits_once(&input, salt, round).await?;
        remaining -= round;
        if remaining == 0 {
            return Ok(input);
        }
    }
}

pub async fn hash_password(password: &str) -> ApiResult<String> {
    let salt = random_bytes(16);
    let hash = subtle_derive_bits(password, &salt, PBKDF2_ITERATIONS).await?;
    Ok(format!(
        "pbkdf2_sha256${}${}${}",
        PBKDF2_ITERATIONS,
        b64u_encode(&salt),
        b64u_encode(&hash)
    ))
}

pub async fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let algo = parts.next().unwrap_or("");
    let iterations = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let salt = parts.next().and_then(|s| b64u_decode(s).ok());
    let expected = parts.next().and_then(|s| b64u_decode(s).ok());
    // Clamp stored parameters: a polluted row must not turn login into a
    // PBKDF2 denial of service.
    if algo != "pbkdf2_sha256" || !(10_000..=2_000_000).contains(&iterations) {
        return false;
    }
    let (Some(salt), Some(expected)) = (salt, expected) else {
        return false;
    };
    if !(8..=64).contains(&salt.len()) || expected.len() != 32 {
        return false;
    }
    match subtle_derive_bits(password, &salt, iterations).await {
        Ok(actual) => constant_time_eq(&actual, &expected),
        Err(_) => false,
    }
}

/// Stored PBKDF2 iteration count, for transparent upgrade on login.
pub fn password_iterations(stored: &str) -> u32 {
    stored
        .split('$')
        .nth(1)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// JWT (HS256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub sid: String,
    pub dev: String,
    pub typ: String,
    pub iat: i64,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlt: Option<String>,
    /// One-time id for sync tokens: consumed at WS handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Unix timestamp (seconds) of the last password verification (login/register/step-up).
    /// Never propagated across /auth/refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_at: Option<i64>,
}

fn sign_hs256(secret: &str, data: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac");
    mac.update(data.as_bytes());
    b64u_encode(&mac.finalize().into_bytes())
}

pub fn sign_jwt(secret: &str, claims: &Claims) -> ApiResult<String> {
    let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
    let header_b64 = b64u_encode(&serde_json::to_vec(&header)?);
    let payload_b64 = b64u_encode(&serde_json::to_vec(claims)?);
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let sig = sign_hs256(secret, &signing_input);
    Ok(format!("{}.{}", signing_input, sig))
}

pub fn verify_jwt(token: &str, secret: &str, expected_typ: &str) -> Result<Claims, &'static str> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed token");
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let expected_sig = sign_hs256(secret, &signing_input);
    if !constant_time_eq(expected_sig.as_bytes(), parts[2].as_bytes()) {
        return Err("bad signature");
    }
    let payload = b64u_decode(parts[1]).map_err(|_| "bad payload encoding")?;
    let claims: Claims = serde_json::from_slice(&payload).map_err(|_| "bad claims")?;
    if claims.typ != expected_typ {
        return Err("wrong token type");
    }
    let now = now_ms() / 1000;
    if claims.exp <= now {
        return Err("token expired");
    }
    Ok(claims)
}

// ---------------------------------------------------------------------------
// Session / request authentication
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: String,
    pub session_id: String,
    pub device_id: String,
    pub platform: String,
    pub quota_bytes: i64,
    /// Access-token issue time (unix seconds).
    #[allow(dead_code)]
    pub iat: i64,
    /// Timestamp (unix seconds) when the user last verified their password.
    pub step_up_at: Option<i64>,
}

pub fn require_step_up(auth: &AuthContext, now_s: i64, message: &str) -> ApiResult<()> {
    let fresh = auth
        .step_up_at
        .map(|t| now_s - t <= crate::config::STEP_UP_MAX_AGE_SECONDS)
        .unwrap_or(false);
    if !fresh {
        return Err(ApiError::new(403, "step_up_required", message));
    }
    Ok(())
}

impl AuthContext {
    /// Sync/data-plane endpoints are for native clients only; web sessions
    /// are limited to auth + dashboard (protocol §3.2).
    pub fn require_native(&self) -> ApiResult<()> {
        if self.platform == "web" {
            return Err(ApiError::forbidden(
                "web sessions cannot access sync endpoints",
            ));
        }
        Ok(())
    }
}

/// If an Origin header is present it must match the service host. Native
/// clients send no Origin; browsers always do on POST.
pub(crate) fn check_origin_if_present(req: &Request) -> ApiResult<()> {
    if req.headers().get("Origin").ok().flatten().is_some() {
        check_origin(req)?;
    }
    Ok(())
}

pub(crate) fn check_origin(req: &Request) -> ApiResult<()> {
    let origin = req
        .headers()
        .get("Origin")
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::forbidden("missing Origin header"))?;
    let req_url = req
        .url()
        .map_err(|_| ApiError::internal("invalid request url"))?;
    let origin_url =
        Url::parse(&origin).map_err(|_| ApiError::forbidden("invalid Origin header"))?;
    if origin_url.host_str() != req_url.host_str()
        || origin_url.scheme() != req_url.scheme()
        || origin_url.port_or_known_default() != req_url.port_or_known_default()
    {
        return Err(ApiError::forbidden("Origin does not match service domain"));
    }
    Ok(())
}

fn bearer_token(req: &Request) -> Option<String> {
    req.headers()
        .get("Authorization")
        .ok()
        .flatten()
        .and_then(|v| {
            let trimmed = v.trim();
            trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
}

pub fn extract_access_token(req: &Request) -> (Option<String>, bool) {
    if let Some(tok) = bearer_token(req) {
        return (Some(tok), false);
    }
    if let Some(cookie) = get_cookie(req, "access_token") {
        return (Some(cookie), true);
    }
    (None, false)
}

pub async fn authenticate(req: &Request, env: &Env) -> ApiResult<AuthContext> {
    let (token_opt, via_cookie) = extract_access_token(req);
    let token = token_opt.ok_or_else(|| ApiError::unauthorized("missing access token"))?;
    if via_cookie && req.method() != Method::Get && req.method() != Method::Head {
        check_origin(req)?;
    }
    let secret = jwt_secret(env)?;
    let claims =
        verify_jwt(&token, &secret, "access").map_err(|e| ApiError::unauthorized(e.to_string()))?;

    let db = env
        .d1("DB")
        .map_err(|e| ApiError::internal(format!("D1 binding error: {e}")))?;
    let row = db
        .prepare(
            "SELECT s.id AS session_id, s.user_id AS user_id, s.device_id AS device_id, \
             s.platform AS platform, s.revoked_at AS revoked_at, s.expires_at AS expires_at, \
             u.quota_bytes AS quota_bytes, u.disabled_at AS user_disabled_at \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?1",
        )
        .bind(&[JsValue::from_str(&claims.sid)])?
        .first::<SessionAuthRow>(None)
        .await?;

    let Some(row) = row else {
        return Err(ApiError::session_revoked("session not found"));
    };
    if row.revoked_at.is_some() || row.expires_at <= now_ms() || row.user_id != claims.sub {
        return Err(ApiError::session_revoked("session revoked"));
    }
    if row.user_disabled_at.is_some() {
        return Err(ApiError::new(
            403,
            "account_disabled",
            "account is disabled",
        ));
    }
    Ok(AuthContext {
        user_id: row.user_id,
        session_id: row.session_id,
        device_id: row.device_id,
        platform: row.platform,
        quota_bytes: row.quota_bytes,
        iat: claims.iat,
        step_up_at: claims.step_up_at,
    })
}

#[derive(Debug, Deserialize)]
struct SessionAuthRow {
    session_id: String,
    user_id: String,
    device_id: String,
    platform: String,
    revoked_at: Option<i64>,
    expires_at: i64,
    quota_bytes: i64,
    user_disabled_at: Option<i64>,
}

pub async fn verify_turnstile(env: &Env, req: &Request, token: &str) -> ApiResult<()> {
    if token.trim().is_empty() {
        return Err(ApiError::bad_request("turnstile_token is required"));
    }
    let secret = env_str(env, "TURNSTILE_SECRET", "");
    if secret.is_empty() {
        // Fail closed. Local development must opt in explicitly via
        // ALLOW_DEV_BYPASS=1 in .dev.vars; never set it in production.
        if env_str(env, "ALLOW_DEV_BYPASS", "") == "1" {
            return Ok(());
        }
        return Err(ApiError::internal("TURNSTILE_SECRET is not configured"));
    }
    let form = format!(
        "secret={}&response={}",
        urlencode(&secret),
        urlencode(token)
    );
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/x-www-form-urlencoded")
        .ok();
    init.with_headers(headers);
    init.with_body(Some(JsValue::from_str(&form)));
    let remote_ip = req
        .headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .unwrap_or_default();
    let body_str = if remote_ip.is_empty() {
        form
    } else {
        format!("{}&remoteip={}", form, urlencode(&remote_ip))
    };
    init.with_body(Some(JsValue::from_str(&body_str)));
    let request = Request::new_with_init(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        &init,
    )?;
    let mut resp = Fetch::Request(request)
        .send()
        .await
        .map_err(|_| ApiError::forbidden("turnstile verification failed"))?;
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| ApiError::forbidden("turnstile verification failed"))?;
    let hostname_ok = match body.get("hostname").and_then(|v| v.as_str()) {
        Some(h) => req
            .url()
            .ok()
            .and_then(|u| u.host_str().map(|host| host == h))
            .unwrap_or(false),
        None => false,
    };
    if body.get("success").and_then(|v| v.as_bool()) == Some(true) && hostname_ok {
        Ok(())
    } else {
        Err(ApiError::forbidden("turnstile verification failed"))
    }
}

fn urlencode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn set_access_cookie(headers: &mut Headers, access_token: &str) {
    let access = format!(
        "access_token={}; HttpOnly; Secure; SameSite=Lax; Path=/api/v1; Max-Age={}",
        access_token, ACCESS_TTL_SECONDS
    );
    let _ = headers.append("Set-Cookie", &access);
}

pub fn set_auth_cookies(headers: &mut Headers, access_token: &str, refresh_token: &str) {
    let access = format!(
        "access_token={}; HttpOnly; Secure; SameSite=Lax; Path=/api/v1; Max-Age={}",
        access_token, ACCESS_TTL_SECONDS
    );
    let refresh = format!(
        "refresh_token={}; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth; Max-Age={}",
        refresh_token, REFRESH_TTL_SECONDS
    );
    let _ = headers.append("Set-Cookie", &access);
    let _ = headers.append("Set-Cookie", &refresh);
}

pub fn clear_auth_cookies(headers: &mut Headers) {
    let access = "access_token=; HttpOnly; Secure; SameSite=Lax; Path=/api/v1; Max-Age=0";
    let refresh = "refresh_token=; HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth; Max-Age=0";
    let _ = headers.append("Set-Cookie", access);
    let _ = headers.append("Set-Cookie", refresh);
}

pub fn new_refresh_token() -> String {
    format!("rt_{}", b64u_encode(&random_bytes(32)))
}

pub fn refresh_token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(exp: i64) -> Claims {
        Claims {
            sub: "usr_test".into(),
            sid: "ses_test".into(),
            dev: "dev_test".into(),
            typ: "access".into(),
            iat: exp - 900,
            exp,
            vlt: None,
            jti: None,
            step_up_at: Some(exp - 900),
        }
    }

    #[test]
    fn jwt_roundtrip() {
        let secret = "test-secret-at-least-32-characters-long";
        let exp = now_ms() / 1000 + 900;
        let token = sign_jwt(secret, &claims(exp)).unwrap();
        let verified = verify_jwt(&token, secret, "access").unwrap();
        assert_eq!(verified.sub, "usr_test");
        assert_eq!(verified.exp, exp);
    }

    #[test]
    fn jwt_rejects_wrong_secret_type_expiry_and_tampering() {
        let secret = "test-secret-at-least-32-characters-long";
        let exp = now_ms() / 1000 + 900;
        let token = sign_jwt(secret, &claims(exp)).unwrap();
        assert!(verify_jwt(&token, "other-secret-at-least-32-characters!", "access").is_err());
        assert!(verify_jwt(&token, secret, "sync").is_err());
        let expired = sign_jwt(secret, &claims(now_ms() / 1000 - 1)).unwrap();
        assert!(verify_jwt(&expired, secret, "access").is_err());
        let mut tampered = token.clone();
        tampered.push('x');
        assert!(verify_jwt(&tampered, secret, "access").is_err());
        assert!(verify_jwt("not.a.jwt.token", secret, "access").is_err());
        assert!(verify_jwt("", secret, "access").is_err());
    }

    #[test]
    fn constant_time_eq_basics() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn refresh_token_format_and_hash() {
        let token = new_refresh_token();
        assert!(token.starts_with("rt_"));
        assert_ne!(token, new_refresh_token());
        assert_eq!(refresh_token_hash(&token), refresh_token_hash(&token));
        assert_ne!(refresh_token_hash(&token), token);
    }

    #[test]
    fn urlencode_escapes_reserved() {
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(urlencode("safe-_.~09azAZ"), "safe-_.~09azAZ");
    }

    #[test]
    fn jwt_step_up_at_claim_roundtrips() {
        let secret = "test-secret-at-least-32-characters-long";
        let exp = now_ms() / 1000 + 900;

        let with_step_up = claims(exp);
        let tok1 = sign_jwt(secret, &with_step_up).unwrap();
        let v1 = verify_jwt(&tok1, secret, "access").unwrap();
        assert_eq!(v1.step_up_at, Some(exp - 900));

        let mut without_step_up = claims(exp);
        without_step_up.step_up_at = None;
        let tok2 = sign_jwt(secret, &without_step_up).unwrap();
        let v2 = verify_jwt(&tok2, secret, "access").unwrap();
        assert_eq!(v2.step_up_at, None);
    }

    #[test]
    fn require_step_up_enforces_fresh_password_verification() {
        let now_s = 1_800_000_000i64;
        let make_auth = |step_up_at| AuthContext {
            user_id: "usr_test".into(),
            session_id: "ses_test".into(),
            device_id: "dev_test".into(),
            platform: "windows".into(),
            quota_bytes: 1024,
            iat: now_s - 5,
            step_up_at,
        };

        let fresh = make_auth(Some(now_s - 10));
        assert!(require_step_up(&fresh, now_s, "need step-up").is_ok());

        let boundary = make_auth(Some(now_s - crate::config::STEP_UP_MAX_AGE_SECONDS));
        assert!(require_step_up(&boundary, now_s, "need step-up").is_ok());

        let expired = make_auth(Some(now_s - crate::config::STEP_UP_MAX_AGE_SECONDS - 1));
        let stale = require_step_up(&expired, now_s, "need step-up").unwrap_err();
        assert_eq!(stale.status, 403);
        assert_eq!(stale.code, "step_up_required");

        let refreshed = require_step_up(&make_auth(None), now_s, "need step-up").unwrap_err();
        assert_eq!(refreshed.status, 403);
        assert_eq!(refreshed.code, "step_up_required");
    }
}
