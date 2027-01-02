use super::*;
use serde::Serialize;

/// Constant-time byte comparison: always scans the longer input so the
/// running time does not reveal the matching prefix or the length.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0) as u32;
        let y = b.get(i).copied().unwrap_or(0) as u32;
        diff |= x ^ y;
    }
    diff == 0
}

/// Admin endpoints exist only when the deployer configured ADMIN_TOKEN;
/// without it they answer 404 like any unknown route so their existence
/// is not advertised. With it, a wrong/missing bearer token is a 401.
async fn require_admin(req: &Request, env: &Env) -> ApiResult<()> {
    let expected = env_str(env, "ADMIN_TOKEN", "");
    if expected.is_empty() {
        return Err(ApiError::not_found("route not found"));
    }
    if expected.len() < ADMIN_TOKEN_MIN_LEN {
        return Err(ApiError::internal(
            "ADMIN_TOKEN is too short (set a random secret of at least 32 characters)",
        ));
    }
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("admin-ip:{}", sha256_hex(client_ip(req).as_bytes())),
        60,
        600_000,
    )
    .await?;
    let provided = req
        .headers()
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
        .unwrap_or_default();
    if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        return Err(ApiError::unauthorized("invalid admin token"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct StatsRow {
    users: i64,
    vaults_active: i64,
    vaults_deleted: i64,
    used_bytes_total: i64,
    sessions_active: i64,
}

pub(super) async fn admin_stats(req: Request, env: &Env) -> ApiResult<Response> {
    require_admin(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let row = db_first::<StatsRow>(
        &db,
        "SELECT (SELECT COUNT(*) FROM users) AS users, \
                (SELECT COUNT(*) FROM vaults WHERE deleted_at IS NULL) AS vaults_active, \
                (SELECT COUNT(*) FROM vaults WHERE deleted_at IS NOT NULL) AS vaults_deleted, \
                (SELECT COALESCE(SUM(used_bytes), 0) FROM vaults) AS used_bytes_total, \
                (SELECT COUNT(*) FROM sessions \
                  WHERE revoked_at IS NULL AND expires_at > ?1) AS sessions_active",
        &[ji(now())],
    )
    .await?
    .ok_or_else(|| ApiError::internal("stats query returned no row"))?;
    Ok(json_response(
        &json!({
            "users": row.users,
            "vaults_active": row.vaults_active,
            "vaults_deleted": row.vaults_deleted,
            "used_bytes_total": row.used_bytes_total,
            "sessions_active": row.sessions_active,
        }),
        200,
    ))
}

#[derive(Debug, Deserialize)]
struct AdminUserRow {
    id: String,
    email: String,
    quota_bytes: i64,
    used_bytes: i64,
    email_verified_at: Option<i64>,
    disabled_at: Option<i64>,
    created_at: i64,
}

impl AdminUserRow {
    fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "email": self.email,
            "quota_bytes": self.quota_bytes,
            "used_bytes": self.used_bytes,
            "email_verified": self.email_verified_at.is_some(),
            "disabled": self.disabled_at.is_some(),
            "created_at": self.created_at,
        })
    }
}

const ADMIN_USER_SELECT: &str =
    "SELECT u.id, u.email, u.quota_bytes, u.email_verified_at, u.disabled_at, u.created_at, \
            COALESCE((SELECT SUM(v.used_bytes) FROM vaults v \
                      WHERE v.user_id = u.id AND v.deleted_at IS NULL), 0) AS used_bytes \
     FROM users u";

pub(super) async fn admin_users(req: Request, env: &Env) -> ApiResult<Response> {
    require_admin(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let rows = db_all::<AdminUserRow>(
        &db,
        &format!("{ADMIN_USER_SELECT} ORDER BY u.created_at LIMIT 500"),
        &[],
    )
    .await?;
    let users: Vec<Value> = rows.iter().map(AdminUserRow::to_json).collect();
    Ok(json_response(&json!({ "users": users }), 200))
}

#[derive(Debug, Deserialize)]
struct PatchAdminUserRequest {
    #[serde(default)]
    quota_bytes: Option<i64>,
    #[serde(default)]
    disabled: Option<bool>,
}

pub(super) async fn admin_patch_user(
    mut req: Request,
    env: &Env,
    user_id: &str,
) -> ApiResult<Response> {
    require_admin(&req, env).await?;
    let body: PatchAdminUserRequest = parse_body(&mut req).await?;
    if let Some(quota) = body.quota_bytes {
        if quota < 0 {
            return Err(ApiError::bad_request("quota_bytes must be >= 0"));
        }
    }
    let db = env.d1("DB").map_err(db_err)?;
    let exists = db_first::<IdRow>(&db, "SELECT id FROM users WHERE id = ?1", &[js(user_id)])
        .await?
        .is_some();
    if !exists {
        return Err(ApiError::not_found("user not found"));
    }
    let now = now();
    if let Some(quota) = body.quota_bytes {
        db_run(
            &db,
            "UPDATE users SET quota_bytes = ?1, updated_at = ?2 WHERE id = ?3",
            &[ji(quota), ji(now), js(user_id)],
        )
        .await?;
    }
    match body.disabled {
        Some(true) => {
            db_run(
                &db,
                "UPDATE users SET disabled_at = ?1, updated_at = ?1 WHERE id = ?2",
                &[ji(now), js(user_id)],
            )
            .await?;
            // Revoke every session and disconnect realtime clients, same
            // as a password reset.
            #[derive(Deserialize)]
            struct SessionIdRow {
                id: String,
            }
            let sessions = db_all::<SessionIdRow>(
                &db,
                "SELECT id FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL",
                &[js(user_id)],
            )
            .await
            .unwrap_or_default();
            db_run(
                &db,
                "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                &[ji(now), js(user_id)],
            )
            .await?;
            let session_ids: Vec<String> = sessions.into_iter().map(|s| s.id).collect();
            close_sessions_websockets(env, &db, user_id, &session_ids).await;
        }
        Some(false) => {
            db_run(
                &db,
                "UPDATE users SET disabled_at = NULL, updated_at = ?1 WHERE id = ?2",
                &[ji(now), js(user_id)],
            )
            .await?;
        }
        None => {}
    }
    let row = db_first::<AdminUserRow>(
        &db,
        &format!("{ADMIN_USER_SELECT} WHERE u.id = ?1"),
        &[js(user_id)],
    )
    .await?
    .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(json_response(&row.to_json(), 200))
}

// ---------------------------------------------------------------------------
// Export: full metadata dump for backup/migration. Users include the
// password hash and vaults the key envelopes (both useless without the
// E2EE passphrase, but needed to restore a working deployment); sessions
// are metadata only, never refresh-token hashes.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize)]
struct ExportUser {
    id: String,
    email: String,
    password_hash: String,
    quota_bytes: i64,
    email_verified_at: Option<i64>,
    disabled_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Deserialize, Serialize)]
struct ExportVault {
    id: String,
    user_id: String,
    name: String,
    kdf_algorithm: String,
    kdf_salt: String,
    kdf_params_json: String,
    wrapped_vault_key: String,
    wrap_nonce: String,
    key_version: i64,
    recovery_wrapped_key: Option<String>,
    recovery_wrap_nonce: Option<String>,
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

#[derive(Debug, Deserialize, Serialize)]
struct ExportSession {
    id: String,
    user_id: String,
    device_id: String,
    device_name: String,
    platform: String,
    expires_at: i64,
    last_active_at: i64,
    revoked_at: Option<i64>,
    created_at: i64,
    security_event: Option<String>,
}

pub(super) async fn admin_export(req: Request, env: &Env) -> ApiResult<Response> {
    require_admin(&req, env).await?;
    let mut after_user_id: Option<String> = None;
    let mut limit: i64 = 500;
    if let Ok(url) = req.url() {
        for (k, v) in url.query_pairs() {
            if k == "after_user_id" && !v.is_empty() {
                after_user_id = Some(v.to_string());
            } else if k == "limit" {
                limit = v
                    .parse::<i64>()
                    .map_err(|_| ApiError::bad_request("limit must be an integer"))?
                    .clamp(1, 1000);
            }
        }
    }
    let db = env.d1("DB").map_err(db_err)?;
    let mut users = if let Some(after) = &after_user_id {
        db_all::<ExportUser>(
            &db,
            "SELECT id, email, password_hash, quota_bytes, email_verified_at, \
                    disabled_at, created_at, updated_at \
             FROM users WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            &[js(after), ji(limit + 1)],
        )
        .await?
    } else {
        db_all::<ExportUser>(
            &db,
            "SELECT id, email, password_hash, quota_bytes, email_verified_at, \
                    disabled_at, created_at, updated_at \
             FROM users ORDER BY id ASC LIMIT ?1",
            &[ji(limit + 1)],
        )
        .await?
    };
    let has_more = users.len() as i64 > limit;
    if has_more {
        users.truncate(limit as usize);
    }
    let next_after_user_id = if has_more {
        users.last().map(|u| u.id.clone())
    } else {
        None
    };
    let mut vaults = Vec::new();
    let mut sessions = Vec::new();
    for chunk in users.chunks(50) {
        let placeholders: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
        let in_clause = placeholders.join(",");
        let binds: Vec<JsValue> = chunk.iter().map(|u| js(&u.id)).collect();
        let mut v_rows = db_all::<ExportVault>(
            &db,
            &format!(
                "SELECT id, user_id, name, kdf_algorithm, kdf_salt, kdf_params_json, \
                        wrapped_vault_key, wrap_nonce, key_version, recovery_wrapped_key, \
                        recovery_wrap_nonce, used_bytes, current_bytes, history_bytes, \
                        reclaiming_bytes, file_count, version_count, retention_days, \
                        max_versions, last_synced_at, deleted_at, created_at \
                 FROM vaults WHERE user_id IN ({in_clause}) ORDER BY id ASC"
            ),
            &binds,
        )
        .await?;
        vaults.append(&mut v_rows);
        let mut s_rows = db_all::<ExportSession>(
            &db,
            &format!(
                "SELECT id, user_id, device_id, device_name, platform, expires_at, \
                        last_active_at, revoked_at, created_at, security_event \
                 FROM sessions WHERE user_id IN ({in_clause}) ORDER BY id ASC"
            ),
            &binds,
        )
        .await?;
        sessions.append(&mut s_rows);
    }
    let payload = json!({
        "exported_at": now(),
        "has_more": has_more,
        "next_after_user_id": next_after_user_id,
        "users": serde_json::to_value(&users)
            .map_err(|e| ApiError::internal(format!("export users: {e}")))?,
        "vaults": serde_json::to_value(&vaults)
            .map_err(|e| ApiError::internal(format!("export vaults: {e}")))?,
        "sessions": serde_json::to_value(&sessions)
            .map_err(|e| ApiError::internal(format!("export sessions: {e}")))?,
    });
    Ok(json_response(&payload, 200))
}

/// Unauthenticated liveness/readiness probe for uptime monitors: checks
/// the D1 binding answers a trivial query.
pub(super) async fn health(env: &Env) -> ApiResult<Response> {
    #[derive(Deserialize)]
    struct OkRow {
        #[allow(dead_code)]
        ok: i64,
    }
    let db_ok = match env.d1("DB") {
        Ok(db) => db_first::<OkRow>(&db, "SELECT 1 AS ok", &[])
            .await
            .map(|row| row.is_some())
            .unwrap_or(false),
        Err(_) => false,
    };
    if db_ok {
        Ok(json_response(
            &json!({
                "status": "ok",
                "db": "ok",
                "version": env!("CARGO_PKG_VERSION"),
            }),
            200,
        ))
    } else {
        Ok(json_response(
            &json!({ "status": "error", "db": "error" }),
            503,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_cases() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreu"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(!constant_time_eq(b"secret-longer", b"secret"));
        assert!(!constant_time_eq(b"", b"secret"));
        assert!(constant_time_eq(b"", b""));
    }
}
