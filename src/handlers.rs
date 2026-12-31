use crate::auth::*;
use crate::error::{empty_response, json_response, ApiError, ApiResult};
use crate::models::*;
use crate::util::*;
use serde::Deserialize;
use serde_json::{json, Value};
use worker::*;
use worker::wasm_bindgen::JsValue;

const DEFAULT_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 2_097_193;

fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}

fn ji(v: i64) -> JsValue {
    JsValue::from_f64(v as f64)
}

fn now() -> i64 {
    now_ms()
}

async fn parse_body<T: for<'de> Deserialize<'de>>(req: &mut Request) -> ApiResult<T> {
    let text = req
        .text()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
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
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(format!("database error: {e}"))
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
    if body.password.chars().count() < 12 {
        return Err(ApiError::bad_request(
            "password must be at least 12 characters",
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
    db.batch(stmts).await.map_err(db_err)?;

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
    let mut body: AuthRequest = parse_body(&mut req).await?;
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
    verify_turnstile(env, &req, &body.turnstile_token).await?;

    let db = env.d1("DB").map_err(db_err)?;
    let user = db
        .prepare("SELECT id, email, password_hash, quota_bytes FROM users WHERE email = ?1")
        .bind(&[js(&email)])
        .map_err(db_err)?
        .first::<UserRow>(None)
        .await
        .map_err(db_err)?;
    let Some(user) = user else {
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
    let via_cookie = body.refresh_token.as_deref().unwrap_or("").is_empty() && cookie_refresh.is_some();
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
    let stmts = vec![
        db.prepare(
            "INSERT OR REPLACE INTO refresh_token_history (token_hash, session_id, rotated_at) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(&[js(&token_hash), js(&session.id), ji(now)])
        .map_err(db_err)?,
        db.prepare(
            "UPDATE sessions SET refresh_token_hash = ?1, last_active_at = ?2 WHERE id = ?3",
        )
        .bind(&[js(&new_hash), ji(now), js(&session.id)])
        .map_err(db_err)?,
    ];
    db.batch(stmts).await.map_err(db_err)?;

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
             ORDER BY last_active_at DESC",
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
    user_id: String,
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
    deleted_at: Option<i64>,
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

async fn load_vault_row(env: &Env, vault_id: &str) -> ApiResult<VaultRow> {
    let db = env.d1("DB").map_err(db_err)?;
    let row = db
        .prepare(
            "SELECT id, user_id, name, kdf_algorithm, kdf_salt, kdf_params_json, wrapped_vault_key, \
             wrap_nonce, key_version, used_bytes, current_bytes, history_bytes, reclaiming_bytes, \
             file_count, version_count, retention_days, max_versions, last_synced_at, deleted_at, created_at \
             FROM vaults WHERE id = ?1",
        )
        .bind(&[js(vault_id)])
        .map_err(db_err)?
        .first::<VaultRow>(None)
        .await
        .map_err(db_err)?;
    row.ok_or_else(|| ApiError::not_found("vault not found"))
}

async fn require_vault(env: &Env, vault_id: &str, user_id: &str) -> ApiResult<VaultRow> {
    let row = load_vault_row(env, vault_id).await?;
    if row.deleted_at.is_some() {
        return Err(ApiError::not_found("vault not found"));
    }
    if row.user_id != user_id {
        return Err(ApiError::forbidden("no permission for this vault"));
    }
    Ok(row)
}

async fn dashboard_vaults(req: Request, env: &Env) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let rows = db
        .prepare(
            "SELECT id, user_id, name, kdf_algorithm, kdf_salt, kdf_params_json, wrapped_vault_key, \
             wrap_nonce, key_version, used_bytes, current_bytes, history_bytes, reclaiming_bytes, \
             file_count, version_count, retention_days, max_versions, last_synced_at, deleted_at, created_at \
             FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL ORDER BY created_at ASC",
        )
        .bind(&[js(&auth.user_id)])
        .map_err(db_err)?
        .all()
        .await
        .map_err(db_err)?
        .results::<VaultRow>()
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
        vaults.push(r.to_json());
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
    let params = &envelope.kdf_params;
    if params.m_kib <= 0 || params.t <= 0 || params.p <= 0 {
        return Err(ApiError::bad_request("invalid kdf_params"));
    }
    if !is_valid_b64u(&envelope.wrapped_vault_key) {
        return Err(ApiError::bad_request("invalid wrapped_vault_key"));
    }
    let nonce = b64u_decode(&envelope.wrap_nonce)?;
    if nonce.len() != 24 {
        return Err(ApiError::bad_request("wrap_nonce must decode to 24 bytes"));
    }
    if envelope.key_version < 1 {
        return Err(ApiError::bad_request("key_version must be >= 1"));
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
    .map_err(db_err)?;

    let row = VaultRow {
        id: vault_id,
        user_id: auth.user_id,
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
        deleted_at: None,
        created_at: now,
    };
    Ok(json_response(&row.to_json(), 201))
}

async fn get_key_envelope(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let row = require_vault(env, vault_id, &auth.user_id).await?;
    Ok(json_response(
        &json!({
            "vault_id": row.id,
            "key_envelope": row.key_envelope()
        }),
        200,
    ))
}

async fn patch_vault(mut req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let current = require_vault(env, vault_id, &auth.user_id).await?;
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
    .map_err(db_err)?;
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
        let mut headers = Headers::new();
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
    let auth = authenticate(&req, env).await?;
    require_vault(env, vault_id, &auth.user_id).await?;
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
    let auth = authenticate(&req, env).await?;
    require_vault(env, vault_id, &auth.user_id).await?;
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
    let auth = authenticate(&req, env).await?;
    require_vault(env, vault_id, &auth.user_id).await?;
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
    let auth = authenticate(&req, env).await?;
    require_vault(env, vault_id, &auth.user_id).await?;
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
        let resp = do_internal_json(
            env,
            vault_id,
            Method::Post,
            &format!("/blobs/{}/register", hash),
            Some(&json!({ "size_bytes": size })),
        )
        .await?;
        let mut resp = resp;
        if resp.status_code() >= 400 {
            return Ok(resp);
        }
        return Ok(json_response(
            &json!({ "hash": hash, "size_bytes": size }),
            200,
        ));
    }

    // Enforce account wide quota before writing to R2.
    let db = env.d1("DB").map_err(db_err)?;
    let used_row = db
        .prepare("SELECT COALESCE(SUM(used_bytes), 0) AS used FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL")
        .bind(&[js(&auth.user_id)])
        .map_err(db_err)?
        .first::<UsedRow>(None)
        .await
        .map_err(db_err)?;
    let used = used_row.map(|r| r.used).unwrap_or(0);
    if used + bytes.len() as i64 > auth.quota_bytes {
        return Err(ApiError::quota_exceeded(auth.quota_bytes, used));
    }

    let mut http_meta = HttpMetadata::default();
    http_meta.content_type = Some("application/octet-stream".to_string());
    bucket
        .put(&key, bytes.clone())
        .http_metadata(http_meta)
        .execute()
        .await
        .map_err(|e| ApiError::internal(format!("R2 put failed: {e}")))?;

    let mut reg_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/register", hash),
        Some(&json!({ "size_bytes": bytes.len() as i64 })),
    )
    .await?;
    if reg_resp.status_code() >= 400 {
        return Ok(reg_resp);
    }
    let reg_body = reg_resp
        .json::<Value>()
        .await
        .unwrap_or_else(|_| json!({}));
    let existed = reg_body
        .get("exists")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(json_response(
        &json!({ "hash": hash, "size_bytes": bytes.len() as i64 }),
        if existed { 200 } else { 201 },
    ))
}

#[derive(Debug, Deserialize)]
struct UsedRow {
    used: i64,
}

async fn download_blob(req: Request, env: &Env, vault_id: &str, hash: &str) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    require_vault(env, vault_id, &auth.user_id).await?;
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

async fn dispatch(mut req: Request, env: &Env) -> ApiResult<Response> {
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
            let auth = authenticate(&req, env).await?;
            let _vault = require_vault(env, vault_id, &auth.user_id).await?;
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
