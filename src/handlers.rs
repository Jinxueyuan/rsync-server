use crate::auth::*;
use crate::error::{empty_response, json_response, ApiError, ApiResult};
use crate::models::*;
use crate::util::*;
use serde::Deserialize;
use serde_json::{json, Value};
use worker::wasm_bindgen::JsValue;
use worker::*;

const DEFAULT_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 2_097_193;
/// Well-formed PBKDF2 hash of a random non-password, used to equalize login
/// timing for unregistered emails.
const DUMMY_PASSWORD_HASH: &str =
    "pbkdf2_sha256$100000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}

fn ji(v: i64) -> JsValue {
    JsValue::from_f64(v as f64)
}

fn now() -> i64 {
    now_ms()
}

const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
const MAX_OPTIONAL_BODY_BYTES: usize = 16 * 1024;

async fn parse_body<T: for<'de> Deserialize<'de>>(req: &mut Request) -> ApiResult<T> {
    let text = req
        .text()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
    if text.len() > MAX_JSON_BODY_BYTES {
        return Err(ApiError::bad_request("request body too large"));
    }
    if text.trim().is_empty() {
        return Err(ApiError::bad_request("request body is required"));
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

async fn parse_optional_body<T: for<'de> Deserialize<'de> + Default>(
    req: &mut Request,
) -> ApiResult<T> {
    let text = req
        .text()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
    if text.len() > MAX_OPTIONAL_BODY_BYTES {
        return Err(ApiError::bad_request("request body too large"));
    }
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(format!("database error: {e}"))
}

fn client_ip(req: &Request) -> String {
    req.headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Fixed-window rate limit backed by D1 (migration 0002). The upsert is a
/// single statement, so concurrent attempts cannot race past the limit.
async fn check_rate_limit(
    db: &d1::D1Database,
    key: &str,
    limit: i64,
    window_ms: i64,
) -> ApiResult<()> {
    #[derive(Deserialize)]
    struct CountRow {
        count: i64,
    }
    let now = now();
    let window_start = now - now.rem_euclid(window_ms);
    let row = db
        .prepare(
            "INSERT INTO auth_rate_limits (key, window_start, count) VALUES (?1, ?2, 1) \
             ON CONFLICT(key) DO UPDATE SET \
               count = CASE WHEN window_start = ?2 THEN count + 1 ELSE 1 END, \
               window_start = ?2 \
             RETURNING count",
        )
        .bind(&[js(key), ji(window_start)])
        .map_err(db_err)?
        .first::<CountRow>(None)
        .await
        .map_err(db_err)?;
    let count = row.map(|r| r.count).unwrap_or(1);
    if count > limit {
        let retry_after = ((window_start + window_ms - now).max(0) / 1000) as u64 + 1;
        return Err(ApiError::rate_limited(retry_after));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

fn auth_payload(
    user_id: &str,
    email: &str,
    quota_bytes: i64,
    session_id: &str,
    access_token: &str,
    refresh_token: &str,
    is_web: bool,
) -> Value {
    json!({
        "user": {
            "id": user_id,
            "email": email,
            "quota_bytes": quota_bytes
        },
        "session_id": session_id,
        "access_token": if is_web { Value::Null } else { Value::String(access_token.to_string()) },
        "access_expires_in": ACCESS_TTL_SECONDS,
        "refresh_token": if is_web { Value::Null } else { Value::String(refresh_token.to_string()) }
    })
}

async fn register(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: AuthRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    if !validate_email(&email) {
        return Err(ApiError::bad_request("invalid email"));
    }
    if body.password.chars().count() < 12 || body.password.len() > 1024 {
        return Err(ApiError::bad_request(
            "password must be at least 12 characters and at most 1024 bytes",
        ));
    }
    if !validate_id(&body.device_id, "dev") {
        return Err(ApiError::bad_request("device_id must be a dev_<ULID>"));
    }
    let device_name = body.device_name.trim().to_string();
    if device_name.is_empty() || device_name.len() > 128 {
        return Err(ApiError::bad_request("invalid device_name"));
    }
    if !validate_platform(&body.platform) {
        return Err(ApiError::bad_request(
            "platform must be android, windows or web",
        ));
    }
    verify_turnstile(env, &req, &body.turnstile_token).await?;

    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("register:{}", sha256_hex(client_ip(&req).as_bytes())),
        20,
        3_600_000,
    )
    .await?;
    let existing = db
        .prepare("SELECT id FROM users WHERE email = ?1")
        .bind(&[js(&email)])
        .map_err(db_err)?
        .first::<EmailRow>(None)
        .await
        .map_err(db_err)?;
    if existing.is_some() {
        return Err(ApiError::bad_request("email already registered"));
    }

    let password_hash = hash_password(&body.password).await?;
    let now = now();
    let user_id = new_id("usr");
    let session_id = new_id("ses");
    let refresh_token = new_refresh_token();
    let refresh_hash = refresh_token_hash(&refresh_token);
    let quota = DEFAULT_QUOTA_BYTES;

    // D1 batch for atomic registration.
    let stmts = vec![
        db.prepare(
            "INSERT INTO users (id, email, password_hash, quota_bytes, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&[
            js(&user_id),
            js(&email),
            js(&password_hash),
            ji(quota),
            ji(now),
            ji(now),
        ])
        .map_err(db_err)?,
        db.prepare(
            "INSERT INTO sessions (id, user_id, device_id, device_name, platform, refresh_token_hash, \
             expires_at, last_active_at, revoked_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
        )
        .bind(&[
            js(&session_id),
            js(&user_id),
            js(&body.device_id),
            js(&device_name),
            js(&body.platform),
            js(&refresh_hash),
            ji(now + REFRESH_TTL_SECONDS * 1000),
            ji(now),
            ji(now),
        ])
        .map_err(db_err)?,
    ];
    if let Err(e) = db.batch(stmts).await {
        if e.to_string().contains("UNIQUE constraint failed") {
            return Err(ApiError::new(
                409,
                "email_conflict",
                "email already registered",
            ));
        }
        return Err(db_err(e));
    }

    let secret = jwt_secret(env)?;
    let claims = Claims {
        sub: user_id.clone(),
        sid: session_id.clone(),
        dev: body.device_id.clone(),
        typ: "access".into(),
        iat: now / 1000,
        exp: now / 1000 + ACCESS_TTL_SECONDS,
        vlt: None,
    };
    let access_token = sign_jwt(&secret, &claims)?;
    let is_web = body.platform == "web";
    let payload = auth_payload(
        &user_id,
        &email,
        quota,
        &session_id,
        &access_token,
        &refresh_token,
        is_web,
    );
    let mut resp = json_response(&payload, 201);
    if is_web {
        set_auth_cookies(resp.headers_mut(), &access_token, &refresh_token);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct EmailRow {
    #[allow(dead_code)]
    id: String,
}

#[derive(Debug, Deserialize)]
struct UserRow {
    id: String,
    email: String,
    password_hash: String,
    quota_bytes: i64,
}

async fn login(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: AuthRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    if !validate_id(&body.device_id, "dev") {
        return Err(ApiError::bad_request("device_id must be a dev_<ULID>"));
    }
    let device_name = body.device_name.trim().to_string();
    if device_name.is_empty() || device_name.len() > 128 {
        return Err(ApiError::bad_request("invalid device_name"));
    }
    if !validate_platform(&body.platform) {
        return Err(ApiError::bad_request(
            "platform must be android, windows or web",
        ));
    }
    if body.password.len() > 1024 {
        return Err(ApiError::unauthorized("invalid email or password"));
    }
    verify_turnstile(env, &req, &body.turnstile_token).await?;

    let db = env.d1("DB").map_err(db_err)?;
    let ip = client_ip(&req);
    check_rate_limit(
        &db,
        &format!("login-ip:{}", sha256_hex(ip.as_bytes())),
        60,
        600_000,
    )
    .await?;
    check_rate_limit(
        &db,
        &format!("login:{}", sha256_hex(format!("{ip}|{email}").as_bytes())),
        20,
        600_000,
    )
    .await?;
    let user = db
        .prepare("SELECT id, email, password_hash, quota_bytes FROM users WHERE email = ?1")
        .bind(&[js(&email)])
        .map_err(db_err)?
        .first::<UserRow>(None)
        .await
        .map_err(db_err)?;
    let Some(user) = user else {
        // Run the same PBKDF2 work as a real account so response timing
        // does not reveal whether the email is registered.
        let _ = verify_password(&body.password, DUMMY_PASSWORD_HASH).await;
        return Err(ApiError::unauthorized("invalid email or password"));
    };
    if !verify_password(&body.password, &user.password_hash).await {
        return Err(ApiError::unauthorized("invalid email or password"));
    }

    let now = now();
    let session_id = new_id("ses");
    let refresh_token = new_refresh_token();
    let refresh_hash = refresh_token_hash(&refresh_token);
    db.prepare(
        "INSERT INTO sessions (id, user_id, device_id, device_name, platform, refresh_token_hash, \
         expires_at, last_active_at, revoked_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
    )
    .bind(&[
        js(&session_id),
        js(&user.id),
        js(&body.device_id),
        js(&device_name),
        js(&body.platform),
        js(&refresh_hash),
        ji(now + REFRESH_TTL_SECONDS * 1000),
        ji(now),
        ji(now),
    ])
    .map_err(db_err)?
    .run()
    .await
    .map_err(db_err)?;

    let secret = jwt_secret(env)?;
    let claims = Claims {
        sub: user.id.clone(),
        sid: session_id.clone(),
        dev: body.device_id.clone(),
        typ: "access".into(),
        iat: now / 1000,
        exp: now / 1000 + ACCESS_TTL_SECONDS,
        vlt: None,
    };
    let access_token = sign_jwt(&secret, &claims)?;
    let is_web = body.platform == "web";
    // The login request may omit turnstile in some clients; `body` fields are not mutated.
    let payload = auth_payload(
        &user.id,
        &user.email,
        user.quota_bytes,
        &session_id,
        &access_token,
        &refresh_token,
        is_web,
    );
    let mut resp = json_response(&payload, 200);
    if is_web {
        set_auth_cookies(resp.headers_mut(), &access_token, &refresh_token);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct SessionRow {
    id: String,
    user_id: String,
    device_id: String,
    platform: String,
    expires_at: i64,
    revoked_at: Option<i64>,
}

async fn refresh(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: RefreshRequest = parse_optional_body(&mut req).await?;
    let cookie_refresh = get_cookie(&req, "refresh_token");
    let via_cookie =
        body.refresh_token.as_deref().unwrap_or("").is_empty() && cookie_refresh.is_some();
    if via_cookie && req.method() != Method::Get {
        // Origin check for cookie-authenticated web refresh.
        let origin = req
            .headers()
            .get("Origin")
            .ok()
            .flatten()
            .ok_or_else(|| ApiError::forbidden("missing Origin header"))?;
        let req_url = req.url().map_err(|_| ApiError::internal("invalid url"))?;
        let origin_url = Url::parse(&origin).map_err(|_| ApiError::forbidden("invalid Origin"))?;
        if origin_url.host_str() != req_url.host_str() {
            return Err(ApiError::forbidden("Origin does not match service domain"));
        }
    }
    let token = body
        .refresh_token
        .clone()
        .filter(|t| !t.is_empty())
        .or(cookie_refresh)
        .ok_or_else(|| ApiError::session_revoked("missing refresh token"))?;
    let token_hash = refresh_token_hash(&token);
    let db = env.d1("DB").map_err(db_err)?;

    let session = db
        .prepare(
            "SELECT id, user_id, device_id, platform, expires_at, revoked_at \
             FROM sessions WHERE refresh_token_hash = ?1",
        )
        .bind(&[js(&token_hash)])
        .map_err(db_err)?
        .first::<SessionRow>(None)
        .await
        .map_err(db_err)?;

    let now = now();
    let Some(session) = session else {
        // Detect replay of an already rotated refresh token.
        let hist = db
            .prepare("SELECT session_id FROM refresh_token_history WHERE token_hash = ?1")
            .bind(&[js(&token_hash)])
            .map_err(db_err)?
            .first::<HistoryRow>(None)
            .await
            .map_err(db_err)?;
        if let Some(h) = hist {
            db.prepare("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
                .bind(&[ji(now), js(&h.session_id)])
                .map_err(db_err)?
                .run()
                .await
                .map_err(db_err)?;
        }
        return Err(ApiError::session_revoked("refresh token invalid or reused"));
    };
    if session.revoked_at.is_some() || session.expires_at <= now {
        return Err(ApiError::session_revoked("session revoked or expired"));
    }

    let new_refresh = new_refresh_token();
    let new_hash = refresh_token_hash(&new_refresh);
    // Compare-and-swap on the old hash: two concurrent refreshes of the same
    // token must not both succeed (the loser would later look like a replay
    // and get the whole session revoked).
    let cas = db
        .prepare(
            "UPDATE sessions SET refresh_token_hash = ?1, last_active_at = ?2 \
             WHERE id = ?3 AND refresh_token_hash = ?4 AND revoked_at IS NULL AND expires_at > ?2",
        )
        .bind(&[js(&new_hash), ji(now), js(&session.id), js(&token_hash)])
        .map_err(db_err)?
        .run()
        .await
        .map_err(db_err)?;
    let changed = cas
        .meta()
        .ok()
        .flatten()
        .and_then(|m| m.changes)
        .unwrap_or(0);
    if changed == 0 {
        // This request read the session before rotation, so it is a
        // concurrent duplicate refresh, not a later replay: do not revoke.
        // (A replay arriving after rotation finds no session by hash and
        // takes the revocation path above.)
        return Err(ApiError::conflict(
            "refresh token was already rotated; retry with the newest token",
        ));
    }
    db.prepare(
        "INSERT OR REPLACE INTO refresh_token_history (token_hash, session_id, rotated_at) \
         VALUES (?1, ?2, ?3)",
    )
    .bind(&[js(&token_hash), js(&session.id), ji(now)])
    .map_err(db_err)?
    .run()
    .await
    .map_err(db_err)?;

    let secret = jwt_secret(env)?;
    let claims = Claims {
        sub: session.user_id.clone(),
        sid: session.id.clone(),
        dev: session.device_id.clone(),
        typ: "access".into(),
        iat: now / 1000,
        exp: now / 1000 + ACCESS_TTL_SECONDS,
        vlt: None,
    };
    let access_token = sign_jwt(&secret, &claims)?;
    let is_web = session.platform == "web" || via_cookie;
    let payload = json!({
        "session_id": session.id,
        "access_token": if is_web { Value::Null } else { Value::String(access_token.clone()) },
        "access_expires_in": ACCESS_TTL_SECONDS,
        "refresh_token": if is_web { Value::Null } else { Value::String(new_refresh.clone()) }
    });
    let mut resp = json_response(&payload, 200);
    if is_web {
        set_auth_cookies(resp.headers_mut(), &access_token, &new_refresh);
    }
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct HistoryRow {
    session_id: String,
}

async fn logout(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: LogoutRequest = parse_optional_body(&mut req).await.unwrap_or_default();
    let cookie_refresh = get_cookie(&req, "refresh_token");
    if cookie_refresh.is_some() || get_cookie(&req, "access_token").is_some() {
        // Cookie based web logout must pass CSRF origin check.
        let has_bearer = req.headers().get("Authorization").ok().flatten().is_some();
        if !has_bearer {
            let origin = req
                .headers()
                .get("Origin")
                .ok()
                .flatten()
                .ok_or_else(|| ApiError::forbidden("missing Origin header"))?;
            let req_url = req.url().map_err(|_| ApiError::internal("invalid url"))?;
            let origin_url =
                Url::parse(&origin).map_err(|_| ApiError::forbidden("invalid Origin"))?;
            if origin_url.host_str() != req_url.host_str() {
                return Err(ApiError::forbidden("Origin does not match service domain"));
            }
        }
    }
    let db = env.d1("DB").map_err(db_err)?;
    let secret = jwt_secret(env)?;
    let mut session_id: Option<String> = None;
    let (access_token, _) = extract_access_token(&req);
    if let Some(tok) = access_token {
        if let Ok(claims) = verify_jwt(&tok, &secret, "access") {
            session_id = Some(claims.sid);
        }
    }
    if session_id.is_none() {
        let token = body
            .refresh_token
            .clone()
            .filter(|t| !t.is_empty())
            .or(cookie_refresh);
        if let Some(tok) = token {
            let hash = refresh_token_hash(&tok);
            let row = db
                .prepare("SELECT id FROM sessions WHERE refresh_token_hash = ?1")
                .bind(&[js(&hash)])
                .map_err(db_err)?
                .first::<IdRow>(None)
                .await
                .map_err(db_err)?;
            session_id = row.map(|r| r.id);
        }
    }
    if let Some(sid) = session_id {
        let now = now();
        db.prepare("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
            .bind(&[ji(now), js(&sid)])
            .map_err(db_err)?
            .run()
            .await
            .map_err(db_err)?;
    }
    let mut resp = empty_response(204);
    clear_auth_cookies(resp.headers_mut());
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct IdRow {
    id: String,
}

async fn list_sessions(req: Request, env: &Env) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let rows = db
        .prepare(
            "SELECT id, device_id, device_name, platform, last_active_at, created_at \
             FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL AND expires_at > ?2 \
             ORDER BY last_active_at DESC LIMIT 100",
        )
        .bind(&[js(&auth.user_id), ji(now())])
        .map_err(db_err)?
        .all()
        .await
        .map_err(db_err)?
        .results::<SessionItemRow>()
        .map_err(db_err)?;
    let sessions: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "device_id": r.device_id,
                "device_name": r.device_name,
                "platform": r.platform,
                "last_active_at": r.last_active_at,
                "created_at": r.created_at,
                "is_current": r.id == auth.session_id
            })
        })
        .collect();
    Ok(json_response(&json!({ "sessions": sessions }), 200))
}

#[derive(Debug, Deserialize)]
struct SessionItemRow {
    id: String,
    device_id: String,
    device_name: String,
    platform: String,
    last_active_at: i64,
    created_at: i64,
}

async fn revoke_session(req: Request, env: &Env, session_id: &str) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let row = db
        .prepare("SELECT id, user_id FROM sessions WHERE id = ?1")
        .bind(&[js(session_id)])
        .map_err(db_err)?
        .first::<OwnedSessionRow>(None)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Err(ApiError::not_found("session not found"));
    };
    if row.user_id != auth.user_id {
        return Err(ApiError::forbidden(
            "session does not belong to current user",
        ));
    }
    db.prepare("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
        .bind(&[ji(now()), js(session_id)])
        .map_err(db_err)?
        .run()
        .await
        .map_err(db_err)?;
    Ok(empty_response(204))
}

#[derive(Debug, Deserialize)]
struct OwnedSessionRow {
    #[allow(dead_code)]
    id: String,
    user_id: String,
}

// ---------------------------------------------------------------------------
// Vault handlers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct VaultRow {
    id: String,
    name: String,
    kdf_algorithm: String,
    kdf_salt: String,
    kdf_params_json: String,
    wrapped_vault_key: String,
    wrap_nonce: String,
    key_version: i64,
    used_bytes: i64,
    current_bytes: i64,
    history_bytes: i64,
    reclaiming_bytes: i64,
    file_count: i64,
    version_count: i64,
    retention_days: i64,
    max_versions: i64,
    last_synced_at: Option<i64>,
    created_at: i64,
}

impl VaultRow {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "key_version": self.key_version,
            "used_bytes": self.used_bytes,
            "current_bytes": self.current_bytes,
            "history_bytes": self.history_bytes,
            "reclaiming_bytes": self.reclaiming_bytes,
            "file_count": self.file_count,
            "version_count": self.version_count,
            "retention_days": self.retention_days,
            "max_versions": self.max_versions,
            "last_synced_at": self.last_synced_at,
            "created_at": self.created_at
        })
    }

    fn key_envelope(&self) -> Value {
        let kdf_params: Value =
            serde_json::from_str(&self.kdf_params_json).unwrap_or_else(|_| json!({}));
        json!({
            "kdf_algorithm": self.kdf_algorithm,
            "kdf_salt": self.kdf_salt,
            "kdf_params": kdf_params,
            "wrapped_vault_key": self.wrapped_vault_key,
            "wrap_nonce": self.wrap_nonce,
            "key_version": self.key_version
        })
    }
}

/// Authenticate and load the vault in a single D1 query (sessions + users +
/// vaults JOIN) instead of two serial round trips on every vault request.
async fn authenticate_vault(
    req: &Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<(AuthContext, VaultRow)> {
    let (token_opt, via_cookie) = extract_access_token(req);
    let token = token_opt.ok_or_else(|| ApiError::unauthorized("missing access token"))?;
    if via_cookie && req.method() != Method::Get && req.method() != Method::Head {
        check_origin(req)?;
    }
    let claims = verify_jwt(&token, &jwt_secret(env)?, "access")
        .map_err(|e| ApiError::unauthorized(e.to_string()))?;
    #[derive(Deserialize)]
    struct Row {
        session_id: String,
        user_id: String,
        device_id: String,
        revoked_at: Option<i64>,
        session_expires_at: i64,
        quota_bytes: i64,
        v_id: Option<String>,
        v_user_id: Option<String>,
        v_name: Option<String>,
        v_kdf_algorithm: Option<String>,
        v_kdf_salt: Option<String>,
        v_kdf_params_json: Option<String>,
        v_wrapped_vault_key: Option<String>,
        v_wrap_nonce: Option<String>,
        v_key_version: Option<i64>,
        v_used_bytes: Option<i64>,
        v_current_bytes: Option<i64>,
        v_history_bytes: Option<i64>,
        v_reclaiming_bytes: Option<i64>,
        v_file_count: Option<i64>,
        v_version_count: Option<i64>,
        v_retention_days: Option<i64>,
        v_max_versions: Option<i64>,
        v_last_synced_at: Option<i64>,
        v_deleted_at: Option<i64>,
        v_created_at: Option<i64>,
    }
    let db = env.d1("DB").map_err(db_err)?;
    let row = db
        .prepare(
            "SELECT s.id AS session_id, s.user_id AS user_id, s.device_id AS device_id, \
             s.revoked_at AS revoked_at, \
             s.expires_at AS session_expires_at, u.quota_bytes AS quota_bytes, \
             v.id AS v_id, v.user_id AS v_user_id, v.name AS v_name, \
             v.kdf_algorithm AS v_kdf_algorithm, v.kdf_salt AS v_kdf_salt, \
             v.kdf_params_json AS v_kdf_params_json, \
             v.wrapped_vault_key AS v_wrapped_vault_key, v.wrap_nonce AS v_wrap_nonce, \
             v.key_version AS v_key_version, v.used_bytes AS v_used_bytes, \
             v.current_bytes AS v_current_bytes, v.history_bytes AS v_history_bytes, \
             v.reclaiming_bytes AS v_reclaiming_bytes, v.file_count AS v_file_count, \
             v.version_count AS v_version_count, v.retention_days AS v_retention_days, \
             v.max_versions AS v_max_versions, v.last_synced_at AS v_last_synced_at, \
             v.deleted_at AS v_deleted_at, v.created_at AS v_created_at \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             LEFT JOIN vaults v ON v.id = ?2 \
             WHERE s.id = ?1",
        )
        .bind(&[js(&claims.sid), js(vault_id)])
        .map_err(db_err)?
        .first::<Row>(None)
        .await
        .map_err(db_err)?;
    let Some(row) = row else {
        return Err(ApiError::session_revoked("session not found"));
    };
    if row.revoked_at.is_some() || row.session_expires_at <= now() || row.user_id != claims.sub {
        return Err(ApiError::session_revoked("session revoked"));
    }
    if row.v_id.is_none() || row.v_deleted_at.is_some() {
        return Err(ApiError::not_found("vault not found"));
    }
    if row.v_user_id.as_deref() != Some(row.user_id.as_str()) {
        return Err(ApiError::forbidden("no permission for this vault"));
    }
    let auth = AuthContext {
        user_id: row.user_id.clone(),
        session_id: row.session_id,
        device_id: row.device_id,
        quota_bytes: row.quota_bytes,
    };
    let vault = VaultRow {
        id: row.v_id.unwrap_or_default(),
        name: row.v_name.unwrap_or_default(),
        kdf_algorithm: row.v_kdf_algorithm.unwrap_or_default(),
        kdf_salt: row.v_kdf_salt.unwrap_or_default(),
        kdf_params_json: row.v_kdf_params_json.unwrap_or_default(),
        wrapped_vault_key: row.v_wrapped_vault_key.unwrap_or_default(),
        wrap_nonce: row.v_wrap_nonce.unwrap_or_default(),
        key_version: row.v_key_version.unwrap_or(0),
        used_bytes: row.v_used_bytes.unwrap_or(0),
        current_bytes: row.v_current_bytes.unwrap_or(0),
        history_bytes: row.v_history_bytes.unwrap_or(0),
        reclaiming_bytes: row.v_reclaiming_bytes.unwrap_or(0),
        file_count: row.v_file_count.unwrap_or(0),
        version_count: row.v_version_count.unwrap_or(0),
        retention_days: row.v_retention_days.unwrap_or(0),
        max_versions: row.v_max_versions.unwrap_or(0),
        last_synced_at: row.v_last_synced_at,
        created_at: row.v_created_at.unwrap_or(0),
    };
    Ok((auth, vault))
}

async fn dashboard_vaults(req: Request, env: &Env) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    #[derive(Deserialize)]
    struct DashboardRow {
        id: String,
        name: String,
        key_version: i64,
        used_bytes: i64,
        current_bytes: i64,
        history_bytes: i64,
        reclaiming_bytes: i64,
        file_count: i64,
        version_count: i64,
        retention_days: i64,
        max_versions: i64,
        last_synced_at: Option<i64>,
        created_at: i64,
    }
    let rows = db
        .prepare(
            "SELECT id, name, key_version, used_bytes, current_bytes, history_bytes, \
             reclaiming_bytes, file_count, version_count, retention_days, max_versions, \
             last_synced_at, created_at \
             FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL ORDER BY created_at ASC LIMIT 200",
        )
        .bind(&[js(&auth.user_id)])
        .map_err(db_err)?
        .all()
        .await
        .map_err(db_err)?
        .results::<DashboardRow>()
        .map_err(db_err)?;

    let mut total_used = 0i64;
    let mut total_current = 0i64;
    let mut total_history = 0i64;
    let mut total_reclaiming = 0i64;
    let mut vaults = Vec::new();
    for r in rows {
        total_used += r.used_bytes;
        total_current += r.current_bytes;
        total_history += r.history_bytes;
        total_reclaiming += r.reclaiming_bytes;
        vaults.push(json!({
            "id": r.id,
            "name": r.name,
            "key_version": r.key_version,
            "used_bytes": r.used_bytes,
            "current_bytes": r.current_bytes,
            "history_bytes": r.history_bytes,
            "reclaiming_bytes": r.reclaiming_bytes,
            "file_count": r.file_count,
            "version_count": r.version_count,
            "retention_days": r.retention_days,
            "max_versions": r.max_versions,
            "last_synced_at": r.last_synced_at,
            "created_at": r.created_at
        }));
    }
    let payload = json!({
        "total_used_bytes": total_used,
        "total_current_bytes": total_current,
        "total_history_bytes": total_history,
        "total_reclaiming_bytes": total_reclaiming,
        "quota_bytes": auth.quota_bytes,
        "vaults": vaults
    });
    Ok(json_response(&payload, 200))
}

fn validate_key_envelope(envelope: &KeyEnvelope) -> ApiResult<()> {
    if envelope.kdf_algorithm != "argon2id" {
        return Err(ApiError::bad_request("kdf_algorithm must be argon2id"));
    }
    let salt = b64u_decode(&envelope.kdf_salt)?;
    if salt.len() != 32 {
        return Err(ApiError::bad_request("kdf_salt must decode to 32 bytes"));
    }
    // Bound KDF parameters so a malicious/buggy device cannot store values
    // that OOM or hang every other device at unlock time. The protocol's
    // fixed parameters are m_kib=65536, t=3, p=1.
    let params = &envelope.kdf_params;
    if !(8192..=1_048_576).contains(&params.m_kib)
        || !(1..=10).contains(&params.t)
        || !(1..=8).contains(&params.p)
    {
        return Err(ApiError::bad_request("invalid kdf_params"));
    }
    // 32-byte VaultKey sealed with XChaCha20-Poly1305 = 48 bytes ciphertext.
    let wrapped = b64u_decode(&envelope.wrapped_vault_key)?;
    if wrapped.len() != 48 {
        return Err(ApiError::bad_request(
            "wrapped_vault_key must decode to 48 bytes",
        ));
    }
    let nonce = b64u_decode(&envelope.wrap_nonce)?;
    if nonce.len() != 24 {
        return Err(ApiError::bad_request("wrap_nonce must decode to 24 bytes"));
    }
    if !(1..=1000).contains(&envelope.key_version) {
        return Err(ApiError::bad_request(
            "key_version must be between 1 and 1000",
        ));
    }
    Ok(())
}

/// Vault names must be unique per user among non-deleted vaults.
async fn ensure_unique_vault_name(
    db: &d1::D1Database,
    user_id: &str,
    name: &str,
    exclude_vault_id: Option<&str>,
) -> ApiResult<()> {
    #[derive(Deserialize)]
    struct ExistsRow {
        #[allow(dead_code)]
        x: i64,
    }
    let (sql, bind) = match exclude_vault_id {
        Some(id) => (
            "SELECT 1 AS x FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL AND name = ?2 AND id != ?3 LIMIT 1",
            vec![js(user_id), js(name), js(id)],
        ),
        None => (
            "SELECT 1 AS x FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL AND name = ?2 LIMIT 1",
            vec![js(user_id), js(name)],
        ),
    };
    let row = db
        .prepare(sql)
        .bind(&bind)
        .map_err(db_err)?
        .first::<ExistsRow>(None)
        .await
        .map_err(db_err)?;
    if row.is_some() {
        return Err(ApiError::new(
            409,
            "name_conflict",
            "vault name already exists",
        ));
    }
    Ok(())
}

async fn create_vault(mut req: Request, env: &Env) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let body: CreateVaultRequest = parse_body(&mut req).await?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(ApiError::bad_request("invalid vault name"));
    }
    let retention_days = body
        .retention_days
        .unwrap_or_else(|| env_i64(env, "DEFAULT_RETENTION_DAYS", 30));
    let max_versions = body
        .max_versions
        .unwrap_or_else(|| env_i64(env, "DEFAULT_MAX_VERSIONS_PER_FILE", 30));
    if !(1..=3650).contains(&retention_days) {
        return Err(ApiError::bad_request(
            "retention_days must be between 1 and 3650",
        ));
    }
    if !(1..=1000).contains(&max_versions) {
        return Err(ApiError::bad_request(
            "max_versions must be between 1 and 1000",
        ));
    }
    let envelope = body
        .key_envelope
        .ok_or_else(|| ApiError::bad_request("key_envelope is required"))?;
    validate_key_envelope(&envelope)?;

    let now = now();
    let vault_id = new_id("vlt");
    let kdf_params_json = serde_json::to_string(&envelope.kdf_params)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let db = env.d1("DB").map_err(db_err)?;
    ensure_unique_vault_name(&db, &auth.user_id, &name, None).await?;
    db.prepare(
        "INSERT INTO vaults (id, user_id, name, kdf_algorithm, kdf_salt, kdf_params_json, \
         wrapped_vault_key, wrap_nonce, key_version, used_bytes, current_bytes, history_bytes, \
         reclaiming_bytes, file_count, version_count, retention_days, max_versions, \
         last_synced_at, deleted_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 0, 0, 0, 0, ?10, ?11, NULL, NULL, ?12)",
    )
    .bind(&[
        js(&vault_id),
        js(&auth.user_id),
        js(&name),
        js(&envelope.kdf_algorithm),
        js(&envelope.kdf_salt),
        js(&kdf_params_json),
        js(&envelope.wrapped_vault_key),
        js(&envelope.wrap_nonce),
        ji(envelope.key_version),
        ji(retention_days),
        ji(max_versions),
        ji(now),
    ])
    .map_err(db_err)?
    .run()
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE constraint failed") {
            ApiError::new(409, "name_conflict", "vault name already exists")
        } else {
            db_err(e)
        }
    })?;

    let row = VaultRow {
        id: vault_id,
        name,
        kdf_algorithm: envelope.kdf_algorithm,
        kdf_salt: envelope.kdf_salt,
        kdf_params_json,
        wrapped_vault_key: envelope.wrapped_vault_key,
        wrap_nonce: envelope.wrap_nonce,
        key_version: envelope.key_version,
        used_bytes: 0,
        current_bytes: 0,
        history_bytes: 0,
        reclaiming_bytes: 0,
        file_count: 0,
        version_count: 0,
        retention_days,
        max_versions,
        last_synced_at: None,
        created_at: now,
    };
    Ok(json_response(&row.to_json(), 201))
}

async fn get_key_envelope(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (_auth, row) = authenticate_vault(&req, env, vault_id).await?;
    Ok(json_response(
        &json!({
            "vault_id": row.id,
            "key_envelope": row.key_envelope()
        }),
        200,
    ))
}

async fn patch_vault(mut req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (auth, current) = authenticate_vault(&req, env, vault_id).await?;
    let body: PatchVaultRequest = parse_body(&mut req).await?;
    let mut name = current.name.clone();
    let mut retention = current.retention_days;
    let mut max_versions = current.max_versions;
    if let Some(n) = body.name {
        let n = n.trim().to_string();
        if n.is_empty() || n.chars().count() > 128 {
            return Err(ApiError::bad_request("invalid vault name"));
        }
        name = n;
    }
    if let Some(r) = body.retention_days {
        if !(1..=3650).contains(&r) {
            return Err(ApiError::bad_request(
                "retention_days must be between 1 and 3650",
            ));
        }
        retention = r;
    }
    if let Some(m) = body.max_versions {
        if !(1..=1000).contains(&m) {
            return Err(ApiError::bad_request(
                "max_versions must be between 1 and 1000",
            ));
        }
        max_versions = m;
    }
    let db = env.d1("DB").map_err(db_err)?;
    ensure_unique_vault_name(&db, &auth.user_id, &name, Some(vault_id)).await?;
    db.prepare("UPDATE vaults SET name = ?1, retention_days = ?2, max_versions = ?3 WHERE id = ?4")
        .bind(&[js(&name), ji(retention), ji(max_versions), js(vault_id)])
        .map_err(db_err)?
        .run()
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE constraint failed") {
                ApiError::new(409, "name_conflict", "vault name already exists")
            } else {
                db_err(e)
            }
        })?;
    let mut updated = current;
    updated.name = name;
    updated.retention_days = retention;
    updated.max_versions = max_versions;
    Ok(json_response(&updated.to_json(), 200))
}

async fn do_stub(env: &Env, vault_id: &str) -> ApiResult<Stub> {
    let ns = env
        .durable_object("SYNC_COORDINATOR")
        .map_err(|e| ApiError::internal(format!("DO binding error: {e}")))?;
    let id = ns
        .id_from_name(vault_id)
        .map_err(|e| ApiError::internal(format!("DO id error: {e}")))?;
    id.get_stub()
        .map_err(|e| ApiError::internal(format!("DO stub error: {e}")))
}

async fn forward_to_do(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let stub = do_stub(env, vault_id).await?;
    stub.fetch_with_request(req)
        .await
        .map_err(|e| ApiError::internal(format!("coordinator error: {e}")))
}

async fn do_internal_json(
    env: &Env,
    vault_id: &str,
    method: Method,
    subpath: &str,
    payload: Option<&Value>,
) -> ApiResult<Response> {
    let url = format!("https://do.internal/api/v1/vaults/{}{}", vault_id, subpath);
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(p) = payload {
        let headers = Headers::new();
        headers.set("Content-Type", "application/json").ok();
        init.with_headers(headers);
        init.with_body(Some(JsValue::from_str(&p.to_string())));
    }
    let req = Request::new_with_init(&url, &init)
        .map_err(|e| ApiError::internal(format!("build DO request: {e}")))?;
    let stub = do_stub(env, vault_id).await?;
    stub.fetch_with_request(req)
        .await
        .map_err(|e| ApiError::internal(format!("coordinator error: {e}")))
}

async fn delete_vault(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (_auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    let db = env.d1("DB").map_err(db_err)?;
    db.prepare("UPDATE vaults SET deleted_at = ?1 WHERE id = ?2")
        .bind(&[ji(now()), js(vault_id)])
        .map_err(db_err)?
        .run()
        .await
        .map_err(db_err)?;
    // Notify the coordinator to close websockets and run batched cleanup.
    let _ = do_internal_json(env, vault_id, Method::Post, "/_internal/vault-delete", None).await;
    Ok(json_response(&json!({ "status": "deleting" }), 202))
}

async fn issue_sync_token(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    let ttl = env_i64(env, "SYNC_TOKEN_TTL_SECONDS", 120);
    let socket_auth = env_i64(env, "SOCKET_AUTH_SECONDS", 900);
    let now = now();
    let claims = Claims {
        sub: auth.user_id.clone(),
        sid: auth.session_id.clone(),
        dev: auth.device_id.clone(),
        typ: "sync".into(),
        iat: now / 1000,
        exp: now / 1000 + ttl,
        vlt: Some(vault_id.to_string()),
    };
    let token = sign_jwt(&jwt_secret(env)?, &claims)?;
    let url = req.url().map_err(|_| ApiError::internal("invalid url"))?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    let host = match url.port() {
        Some(p) => format!("{}:{}", url.host_str().unwrap_or("localhost"), p),
        None => url.host_str().unwrap_or("localhost").to_string(),
    };
    let ws_url = format!("{}://{}/api/v1/vaults/{}/ws", scheme, host, vault_id);
    Ok(json_response(
        &json!({
            "vault_id": vault_id,
            "sync_token": token,
            "expires_in": ttl,
            "socket_auth_seconds": socket_auth,
            "ws_url": ws_url
        }),
        200,
    ))
}

// ---------------------------------------------------------------------------
// Blob handlers
// ---------------------------------------------------------------------------

async fn blobs_missing(mut req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (_auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    let body: MissingBlobsRequest = parse_body(&mut req).await?;
    if body.hashes.is_empty() || body.hashes.len() > 200 {
        return Err(ApiError::bad_request(
            "hashes must contain between 1 and 200 items",
        ));
    }
    for h in &body.hashes {
        if !is_sha256_hex(h) {
            return Err(ApiError::bad_request(
                "hashes must be lower-case 64-char sha256 hex",
            ));
        }
    }
    // Forward a reconstructed request to the DO.
    do_internal_json(
        env,
        vault_id,
        Method::Post,
        "/blobs/missing",
        Some(&serde_json::to_value(&body).map_err(|e| ApiError::internal(e.to_string()))?),
    )
    .await
}

async fn upload_blob(
    mut req: Request,
    env: &Env,
    vault_id: &str,
    hash: &str,
) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    if !is_sha256_hex(hash) {
        return Err(ApiError::bad_request("invalid ciphertextSha256"));
    }
    if let Ok(Some(cl)) = req.headers().get("Content-Length") {
        if let Ok(n) = cl.trim().parse::<usize>() {
            if n > MAX_CHUNK_BYTES {
                return Err(ApiError::bad_request(
                    "ciphertext chunk exceeds maximum size",
                ));
            }
        }
    }
    let bytes = req
        .bytes()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
    if bytes.len() > MAX_CHUNK_BYTES {
        return Err(ApiError::bad_request(
            "ciphertext chunk exceeds maximum size",
        ));
    }
    // The URL hash is the content address: never store bytes that do not
    // hash to it, and never let an existing (possibly poisoned) object
    // short-circuit a correct upload.
    if sha256_hex(&bytes) != hash {
        return Err(ApiError::bad_request(
            "blob content does not match its sha256 hash",
        ));
    }
    let size_bytes = bytes.len() as i64;
    let bucket = env
        .bucket("BLOBS")
        .map_err(|e| ApiError::internal(format!("R2 binding error: {e}")))?;
    let key = format!("vaults/{}/{}", vault_id, hash);

    if let Some(existing) = bucket
        .head(&key)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        let size = existing.size() as i64;
        if size == size_bytes {
            let resp = do_internal_json(
                env,
                vault_id,
                Method::Post,
                &format!("/blobs/{}/register", hash),
                Some(&json!({ "size_bytes": size })),
            )
            .await?;
            let resp = resp;
            if resp.status_code() >= 400 {
                return Ok(resp);
            }
            return Ok(json_response(
                &json!({ "hash": hash, "size_bytes": size }),
                200,
            ));
        }
        // Existing object has the wrong size for this hash: fall through
        // and overwrite it with the verified bytes.
    }

    // Enforce account-wide quota atomically before writing to R2. The
    // reservation bridges the DO stats-flush delay: vaults.used_bytes alone
    // is stale for seconds, which concurrent uploads could overshoot.
    // Reservations expire after 120s, by which time the flush (5s debounce)
    // has folded the blob into used_bytes.
    let db = env.d1("DB").map_err(db_err)?;
    let reservation_id = new_id("res");
    let now = now();
    let _ = db
        .prepare("DELETE FROM quota_reservations WHERE user_id = ?1 AND expires_at <= ?2")
        .bind(&[js(&auth.user_id), ji(now)])
        .map_err(db_err)?
        .run()
        .await;
    let reserved = db
        .prepare(
            "INSERT INTO quota_reservations (id, user_id, vault_id, hash, bytes, expires_at, created_at) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE (SELECT COALESCE(SUM(used_bytes), 0) FROM vaults \
                    WHERE user_id = ?2 AND deleted_at IS NULL) \
                 + (SELECT COALESCE(SUM(bytes), 0) FROM quota_reservations \
                    WHERE user_id = ?2 AND expires_at > ?7) \
                 + ?5 <= ?8",
        )
        .bind(&[
            js(&reservation_id),
            js(&auth.user_id),
            js(vault_id),
            js(hash),
            ji(size_bytes),
            ji(now + 120_000),
            ji(now),
            ji(auth.quota_bytes),
        ])
        .map_err(db_err)?
        .run()
        .await
        .map_err(db_err)?;
    let reserved_ok = reserved
        .meta()
        .ok()
        .flatten()
        .and_then(|m| m.changes)
        .unwrap_or(0)
        > 0;
    if !reserved_ok {
        let used_row = db
            .prepare("SELECT COALESCE(SUM(used_bytes), 0) AS used FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL")
            .bind(&[js(&auth.user_id)])
            .map_err(db_err)?
            .first::<UsedRow>(None)
            .await
            .map_err(db_err)?;
        return Err(ApiError::quota_exceeded(
            auth.quota_bytes,
            used_row.map(|r| r.used).unwrap_or(0),
        ));
    }

    let http_meta = HttpMetadata {
        content_type: Some("application/octet-stream".to_string()),
        ..Default::default()
    };
    if let Err(e) = bucket
        .put(&key, bytes)
        .http_metadata(http_meta)
        .execute()
        .await
    {
        let _ = db
            .prepare("DELETE FROM quota_reservations WHERE id = ?1")
            .bind(&[js(&reservation_id)])
            .map_err(db_err)?
            .run()
            .await;
        return Err(ApiError::internal(format!("R2 put failed: {e}")));
    }

    let mut reg_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/register", hash),
        Some(&json!({ "size_bytes": size_bytes })),
    )
    .await?;
    if reg_resp.status_code() >= 400 {
        // Keep the reservation until it expires so repeated register
        // failures cannot accumulate uncounted R2 objects for free.
        return Ok(reg_resp);
    }
    let reg_body = reg_resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    let existed = reg_body
        .get("exists")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(json_response(
        &json!({ "hash": hash, "size_bytes": size_bytes }),
        if existed { 200 } else { 201 },
    ))
}

#[derive(Debug, Deserialize)]
struct UsedRow {
    used: i64,
}

async fn download_blob(req: Request, env: &Env, vault_id: &str, hash: &str) -> ApiResult<Response> {
    let (_auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    if !is_sha256_hex(hash) {
        return Err(ApiError::bad_request("invalid ciphertextSha256"));
    }
    // Register a 180-second download lease in the DO to protect against concurrent GC.
    let lease_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/lease", hash),
        Some(&json!({ "hash": hash, "ttl_seconds": 180 })),
    )
    .await?;
    if lease_resp.status_code() >= 400 {
        return Ok(lease_resp);
    }
    let bucket = env
        .bucket("BLOBS")
        .map_err(|e| ApiError::internal(format!("R2 binding error: {e}")))?;
    let key = format!("vaults/{}/{}", vault_id, hash);
    let obj = bucket
        .get(&key)
        .execute()
        .await
        .map_err(|e| ApiError::internal(format!("R2 get failed: {e}")))?;
    let Some(obj) = obj else {
        return Err(ApiError::not_found("ciphertext blob not found"));
    };
    let size = obj.size();
    let body = obj
        .body()
        .ok_or_else(|| ApiError::not_found("ciphertext blob body missing"))?;
    let stream = body
        .stream()
        .map_err(|e| ApiError::internal(format!("R2 stream error: {e}")))?;
    let mut resp = Response::from_stream(stream)
        .map_err(|e| ApiError::internal(format!("stream response error: {e}")))?;
    resp = resp.with_status(200);
    let headers = resp.headers_mut();
    let _ = headers.set("Content-Type", "application/octet-stream");
    let _ = headers.set("Cache-Control", "private, immutable, max-age=31536000");
    let _ = headers.set("Content-Length", &size.to_string());
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Router entry
// ---------------------------------------------------------------------------

pub async fn handle_fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    match dispatch(req, &env).await {
        Ok(resp) => Ok(resp),
        Err(err) => Ok(err.to_response()),
    }
}

async fn dispatch(req: Request, env: &Env) -> ApiResult<Response> {
    let method = req.method().clone();
    let path = req.path();
    let segments: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if segments.len() < 2 || segments[0] != "api" || segments[1] != "v1" {
        return Err(ApiError::not_found("route not found"));
    }
    let rest: Vec<String> = segments[2..].iter().map(|s| s.to_string()).collect();
    let r: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    match (method, r.as_slice()) {
        (Method::Post, ["auth", "register"]) => register(req, env).await,
        (Method::Post, ["auth", "login"]) => login(req, env).await,
        (Method::Post, ["auth", "refresh"]) => refresh(req, env).await,
        (Method::Post, ["auth", "logout"]) => logout(req, env).await,
        (Method::Get, ["auth", "sessions"]) => list_sessions(req, env).await,
        (Method::Delete, ["auth", "sessions", session_id]) => {
            revoke_session(req, env, session_id).await
        }
        (Method::Get, ["dashboard", "vaults"]) => dashboard_vaults(req, env).await,
        (Method::Post, ["vaults"]) => create_vault(req, env).await,
        (Method::Get, ["vaults", vault_id, "key-envelope"]) => {
            get_key_envelope(req, env, vault_id).await
        }
        (Method::Patch, ["vaults", vault_id]) => patch_vault(req, env, vault_id).await,
        (Method::Delete, ["vaults", vault_id]) => delete_vault(req, env, vault_id).await,
        (Method::Post, ["vaults", vault_id, "sync-token"]) => {
            issue_sync_token(req, env, vault_id).await
        }
        (Method::Post, ["vaults", vault_id, "blobs", "missing"]) => {
            blobs_missing(req, env, vault_id).await
        }
        (Method::Put, ["vaults", vault_id, "blobs", hash]) => {
            upload_blob(req, env, vault_id, hash).await
        }
        (Method::Get, ["vaults", vault_id, "blobs", hash]) => {
            download_blob(req, env, vault_id, hash).await
        }
        (Method::Get, ["vaults", vault_id, "ws"]) => {
            validate_vault_id(vault_id)?;
            forward_to_do(req, env, vault_id).await
        }
        (m, [prefix, vault_id, tail @ ..]) if *prefix == "vaults" && !tail.is_empty() => {
            validate_vault_id(vault_id)?;
            let (_auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
            let allowed = match (&m, tail) {
                (Method::Post, [a]) => *a == "commits",
                (Method::Get, [a]) => *a == "changes" || *a == "deleted",
                (Method::Get, [a, _, c]) => *a == "files" && *c == "versions",
                (Method::Post, [a, _, c]) => *a == "files" && *c == "restore",
                (Method::Post, [a, b]) => *a == "history" && *b == "purge",
                (Method::Get, [a, b]) => *a == "history" && *b == "purge-status",
                _ => false,
            };
            if !allowed {
                return Err(ApiError::not_found("route not found"));
            }
            forward_to_do(req, env, vault_id).await
        }
        _ => Err(ApiError::not_found("route not found")),
    }
}

fn validate_vault_id(vault_id: &str) -> ApiResult<()> {
    if validate_id(vault_id, "vlt") {
        Ok(())
    } else {
        Err(ApiError::not_found("vault not found"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::KdfParams;

    fn envelope() -> KeyEnvelope {
        KeyEnvelope {
            kdf_algorithm: "argon2id".into(),
            kdf_salt: crate::util::b64u_encode(&[7u8; 32]),
            kdf_params: KdfParams {
                m_kib: 65536,
                t: 3,
                p: 1,
            },
            wrapped_vault_key: crate::util::b64u_encode(&[9u8; 48]),
            wrap_nonce: crate::util::b64u_encode(&[3u8; 24]),
            key_version: 1,
        }
    }

    #[test]
    fn key_envelope_bounds() {
        assert!(validate_key_envelope(&envelope()).is_ok());
        let mut bad = envelope();
        bad.kdf_params.m_kib = 10_000_000;
        assert!(validate_key_envelope(&bad).is_err());
        let mut bad = envelope();
        bad.kdf_params.t = 0;
        assert!(validate_key_envelope(&bad).is_err());
        let mut bad = envelope();
        bad.wrapped_vault_key = crate::util::b64u_encode(&[9u8; 32]);
        assert!(
            validate_key_envelope(&bad).is_err(),
            "wrapped key must be 48 bytes"
        );
        let mut bad = envelope();
        bad.key_version = 0;
        assert!(validate_key_envelope(&bad).is_err());
        let mut bad = envelope();
        bad.kdf_algorithm = "pbkdf2".into();
        assert!(validate_key_envelope(&bad).is_err());
    }
}
