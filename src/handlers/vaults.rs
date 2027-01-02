use super::*;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct VaultRow {
    id: String,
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
        let mut envelope = json!({
            "kdf_algorithm": self.kdf_algorithm,
            "kdf_salt": self.kdf_salt,
            "kdf_params": kdf_params,
            "wrapped_vault_key": self.wrapped_vault_key,
            "wrap_nonce": self.wrap_nonce,
            "key_version": self.key_version
        });
        if let (Some(wrapped), Some(nonce)) =
            (&self.recovery_wrapped_key, &self.recovery_wrap_nonce)
        {
            envelope["recovery_wrapped_vault_key"] = json!(wrapped);
            envelope["recovery_wrap_nonce"] = json!(nonce);
        }
        envelope
    }
}

/// Authenticate and load the vault in a single D1 query (sessions + users +
/// vaults JOIN) instead of two serial round trips on every vault request.
pub(super) async fn authenticate_vault(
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
        platform: String,
        revoked_at: Option<i64>,
        session_expires_at: i64,
        quota_bytes: i64,
        user_disabled_at: Option<i64>,
        v_id: Option<String>,
        v_user_id: Option<String>,
        v_name: Option<String>,
        v_kdf_algorithm: Option<String>,
        v_kdf_salt: Option<String>,
        v_kdf_params_json: Option<String>,
        v_wrapped_vault_key: Option<String>,
        v_wrap_nonce: Option<String>,
        v_key_version: Option<i64>,
        v_recovery_wrapped_key: Option<String>,
        v_recovery_wrap_nonce: Option<String>,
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
    let row = db_first::<Row>(
        &db,
        "SELECT s.id AS session_id, s.user_id AS user_id, s.device_id AS device_id, \
             s.platform AS platform, s.revoked_at AS revoked_at, \
             s.expires_at AS session_expires_at, u.quota_bytes AS quota_bytes, \
             u.disabled_at AS user_disabled_at, \
             v.id AS v_id, v.user_id AS v_user_id, v.name AS v_name, \
             v.kdf_algorithm AS v_kdf_algorithm, v.kdf_salt AS v_kdf_salt, \
             v.kdf_params_json AS v_kdf_params_json, \
             v.wrapped_vault_key AS v_wrapped_vault_key, v.wrap_nonce AS v_wrap_nonce, \
             v.key_version AS v_key_version, \
             v.recovery_wrapped_key AS v_recovery_wrapped_key, \
             v.recovery_wrap_nonce AS v_recovery_wrap_nonce, \
             v.used_bytes AS v_used_bytes, \
             v.current_bytes AS v_current_bytes, v.history_bytes AS v_history_bytes, \
             v.reclaiming_bytes AS v_reclaiming_bytes, v.file_count AS v_file_count, \
             v.version_count AS v_version_count, v.retention_days AS v_retention_days, \
             v.max_versions AS v_max_versions, v.last_synced_at AS v_last_synced_at, \
             v.deleted_at AS v_deleted_at, v.created_at AS v_created_at \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             LEFT JOIN vaults v ON v.id = ?2 \
             WHERE s.id = ?1",
        &[js(&claims.sid), js(vault_id)],
    )
    .await?;
    let Some(row) = row else {
        return Err(ApiError::session_revoked("session not found"));
    };
    if row.revoked_at.is_some() || row.session_expires_at <= now() || row.user_id != claims.sub {
        return Err(ApiError::session_revoked("session revoked"));
    }
    if row.user_disabled_at.is_some() {
        return Err(ApiError::new(
            403,
            "account_disabled",
            "account is disabled",
        ));
    }
    if row.v_id.is_none() || row.v_deleted_at.is_some() {
        return Err(ApiError::not_found("vault not found"));
    }
    if row.v_user_id.as_deref() != Some(row.user_id.as_str()) {
        // Same response as a nonexistent vault: do not leak existence.
        return Err(ApiError::not_found("vault not found"));
    }
    let auth = AuthContext {
        user_id: row.user_id.clone(),
        session_id: row.session_id,
        device_id: row.device_id,
        platform: row.platform,
        quota_bytes: row.quota_bytes,
        iat: claims.iat,
        step_up_at: claims.step_up_at,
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
        recovery_wrapped_key: row.v_recovery_wrapped_key,
        recovery_wrap_nonce: row.v_recovery_wrap_nonce,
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

pub(super) async fn dashboard_vaults(req: Request, env: &Env) -> ApiResult<Response> {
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
    let rows = db_all::<DashboardRow>(&db, "SELECT id, name, key_version, used_bytes, current_bytes, history_bytes, \
             reclaiming_bytes, file_count, version_count, retention_days, max_versions, \
             last_synced_at, created_at \
             FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL ORDER BY created_at ASC LIMIT 200", &[js(&auth.user_id)]).await?;

    // Totals cover all vaults, not just the 200 listed below.
    #[derive(Deserialize)]
    struct TotalsRow {
        used: i64,
        current: i64,
        history: i64,
        reclaiming: i64,
    }
    let totals = db_first::<TotalsRow>(
        &db,
        "SELECT COALESCE(SUM(used_bytes),0) AS used, COALESCE(SUM(current_bytes),0) AS current, \
         COALESCE(SUM(history_bytes),0) AS history, COALESCE(SUM(reclaiming_bytes),0) AS reclaiming \
         FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL",
        &[js(&auth.user_id)],
    )
    .await?
    .unwrap_or(TotalsRow {
        used: 0,
        current: 0,
        history: 0,
        reclaiming: 0,
    });
    let (total_used, total_current, total_history, total_reclaiming) = (
        totals.used,
        totals.current,
        totals.history,
        totals.reclaiming,
    );
    let mut vaults = Vec::new();
    for r in rows {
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
    // ETag over the exact payload: the dashboard polls every 15s and most
    // polls see no change.
    let etag = format!("\"{}\"", sha256_hex(payload.to_string().as_bytes()));
    if req.headers().get("If-None-Match").ok().flatten().as_deref() == Some(etag.as_str()) {
        let mut resp = empty_response(304);
        let _ = resp.headers_mut().set("ETag", &etag);
        return Ok(resp);
    }
    let mut resp = json_response(&payload, 200);
    let _ = resp.headers_mut().set("ETag", &etag);
    Ok(resp)
}

pub(super) fn validate_key_envelope(envelope: &KeyEnvelope) -> ApiResult<()> {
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
    if !(16_384..=262_144).contains(&params.m_kib)
        || !(2..=5).contains(&params.t)
        || !(1..=4).contains(&params.p)
        || params.m_kib.saturating_mul(params.t) > 524_288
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
    match (
        &envelope.recovery_wrapped_vault_key,
        &envelope.recovery_wrap_nonce,
    ) {
        (Some(wrapped), Some(nonce)) => {
            if b64u_decode(wrapped)?.len() != 48 {
                return Err(ApiError::bad_request(
                    "recovery_wrapped_vault_key must decode to 48 bytes",
                ));
            }
            if b64u_decode(nonce)?.len() != 24 {
                return Err(ApiError::bad_request(
                    "recovery_wrap_nonce must decode to 24 bytes",
                ));
            }
        }
        (None, None) => {}
        _ => {
            return Err(ApiError::bad_request(
                "recovery_wrapped_vault_key and recovery_wrap_nonce must be provided together",
            ))
        }
    }
    if !(1..=1000).contains(&envelope.key_version) {
        return Err(ApiError::bad_request(
            "key_version must be between 1 and 1000",
        ));
    }
    Ok(())
}

/// Vault names must be unique per user among non-deleted vaults.
pub(super) async fn ensure_unique_vault_name(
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
    let row = db_first::<ExistsRow>(db, sql, &bind).await?;
    if row.is_some() {
        return Err(ApiError::new(
            409,
            "name_conflict",
            "vault name already exists",
        ));
    }
    Ok(())
}

pub(super) async fn create_vault(mut req: Request, env: &Env) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    auth.require_native()?;
    let body: CreateVaultRequest = parse_body(&mut req).await?;
    let name = body.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(ApiError::bad_request("invalid vault name"));
    }
    let retention_days = body
        .retention_days
        .unwrap_or_else(|| env_i64(env, "DEFAULT_RETENTION_DAYS", DEFAULT_RETENTION_DAYS));
    let max_versions = body.max_versions.unwrap_or_else(|| {
        env_i64(
            env,
            "DEFAULT_MAX_VERSIONS_PER_FILE",
            DEFAULT_MAX_VERSIONS_PER_FILE,
        )
    });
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
    {
        let db = env.d1("DB").map_err(db_err)?;
        #[derive(Deserialize)]
        struct CountRow {
            n: i64,
        }
        let count = db_first::<CountRow>(
            &db,
            "SELECT COUNT(*) AS n FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL",
            &[js(&auth.user_id)],
        )
        .await?;
        if count.map(|c| c.n).unwrap_or(0) >= 50 {
            return Err(ApiError::bad_request("vault limit reached (50)"));
        }
    }
    validate_key_envelope(&envelope)?;

    let now = now();
    let vault_id = new_id("vlt");
    let kdf_params_json = serde_json::to_string(&envelope.kdf_params)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let db = env.d1("DB").map_err(db_err)?;
    ensure_unique_vault_name(&db, &auth.user_id, &name, None).await?;
    db.prepare(
        "INSERT INTO vaults (id, user_id, name, kdf_algorithm, kdf_salt, kdf_params_json, \
         wrapped_vault_key, wrap_nonce, key_version, recovery_wrapped_key, recovery_wrap_nonce, \
         used_bytes, current_bytes, history_bytes, \
         reclaiming_bytes, file_count, version_count, retention_days, max_versions, \
         last_synced_at, deleted_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, 0, 0, 0, 0, 0, ?12, ?13, NULL, NULL, ?14)",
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
        match &envelope.recovery_wrapped_vault_key {
            Some(v) => js(v),
            None => JsValue::NULL,
        },
        match &envelope.recovery_wrap_nonce {
            Some(v) => js(v),
            None => JsValue::NULL,
        },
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
        recovery_wrapped_key: envelope.recovery_wrapped_vault_key,
        recovery_wrap_nonce: envelope.recovery_wrap_nonce,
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

pub(super) async fn get_key_envelope(
    req: Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<Response> {
    let (auth, row) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    Ok(json_response(
        &json!({
            "vault_id": row.id,
            "key_envelope": row.key_envelope()
        }),
        200,
    ))
}

/// Key rotation: replace the envelope with key_version = expected + 1,
/// compare-and-swap on the current version so concurrent rotations from
/// two devices cannot silently overwrite each other.
pub(super) async fn put_key_envelope(
    mut req: Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<Response> {
    let (auth, current) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    require_step_up(
        &auth,
        now() / 1000,
        "rotating the key envelope requires recent password verification; call /auth/step-up and retry",
    )?;
    let body: UpdateKeyEnvelopeRequest = parse_body(&mut req).await?;
    validate_key_envelope(&body.key_envelope)?;
    if current.recovery_wrapped_key.is_some()
        && body.key_envelope.recovery_wrapped_vault_key.is_none()
        && !body.allow_clear_recovery
    {
        return Err(ApiError::bad_request(
            "cannot clear existing recovery envelope without allow_clear_recovery=true",
        ));
    }
    if body.key_envelope.key_version != body.expected_key_version + 1 {
        return Err(ApiError::bad_request(
            "key_envelope.key_version must be expected_key_version + 1",
        ));
    }
    let envelope = &body.key_envelope;
    let kdf_params_json = serde_json::to_string(&envelope.kdf_params)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let db = env.d1("DB").map_err(db_err)?;
    let result = db_run(
        &db,
        "UPDATE vaults SET kdf_algorithm = ?1, kdf_salt = ?2, kdf_params_json = ?3, \
         wrapped_vault_key = ?4, wrap_nonce = ?5, key_version = ?6, \
         recovery_wrapped_key = ?7, recovery_wrap_nonce = ?8 \
         WHERE id = ?9 AND key_version = ?10 AND deleted_at IS NULL",
        &[
            js(&envelope.kdf_algorithm),
            js(&envelope.kdf_salt),
            js(&kdf_params_json),
            js(&envelope.wrapped_vault_key),
            js(&envelope.wrap_nonce),
            ji(envelope.key_version),
            match &envelope.recovery_wrapped_vault_key {
                Some(v) => js(v),
                None => JsValue::NULL,
            },
            match &envelope.recovery_wrap_nonce {
                Some(v) => js(v),
                None => JsValue::NULL,
            },
            js(vault_id),
            ji(body.expected_key_version),
        ],
    )
    .await?;
    let changed = result
        .meta()
        .ok()
        .flatten()
        .and_then(|m| m.changes)
        .unwrap_or(0);
    if changed == 0 {
        return Err(ApiError::conflict(
            "key_version has changed; refetch the envelope and retry",
        ));
    }
    Ok(json_response(
        &json!({
            "vault_id": vault_id,
            "key_envelope": serde_json::to_value(envelope)?
        }),
        200,
    ))
}

pub(super) async fn patch_vault(
    mut req: Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<Response> {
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

pub(super) async fn do_stub(env: &Env, vault_id: &str) -> ApiResult<Stub> {
    let ns = env
        .durable_object("SYNC_COORDINATOR")
        .map_err(|e| ApiError::internal(format!("DO binding error: {e}")))?;
    let id = ns
        .id_from_name(vault_id)
        .map_err(|e| ApiError::internal(format!("DO id error: {e}")))?;
    id.get_stub()
        .map_err(|e| ApiError::internal(format!("DO stub error: {e}")))
}

pub(super) async fn forward_to_do(
    mut req: Request,
    env: &Env,
    vault_id: &str,
    session_device: Option<&str>,
    session_platform: Option<&str>,
) -> ApiResult<Response> {
    if session_device.is_some() || session_platform.is_some() {
        // Inbound request headers are immutable; clone_mut() rebuilds the
        // request with mutable headers. Strip any client-supplied stamps and
        // set ours from the authenticated session. Fail closed: never
        // forward an unstamped request the DO would have to trust.
        let mut stamped = req
            .clone_mut()
            .map_err(|e| ApiError::internal(format!("clone request: {e}")))?;
        let headers = stamped
            .headers_mut()
            .map_err(|e| ApiError::internal(format!("mutable headers: {e}")))?;
        headers
            .delete("X-Session-Device-Id")
            .map_err(|e| ApiError::internal(format!("strip device header: {e}")))?;
        headers
            .delete("X-Session-Platform")
            .map_err(|e| ApiError::internal(format!("strip platform header: {e}")))?;
        if let Some(device) = session_device {
            headers
                .set("X-Session-Device-Id", device)
                .map_err(|e| ApiError::internal(format!("stamp device header: {e}")))?;
        }
        if let Some(platform) = session_platform {
            headers
                .set("X-Session-Platform", platform)
                .map_err(|e| ApiError::internal(format!("stamp platform header: {e}")))?;
        }
        req = stamped;
    }
    let stub = do_stub(env, vault_id).await?;
    stub.fetch_with_request(req)
        .await
        .map_err(|e| ApiError::internal(format!("coordinator error: {e}")))
}

pub(super) async fn do_internal_json(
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

pub(super) async fn delete_vault(req: Request, env: &Env, vault_id: &str) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    // Deleting an entire vault is irreversible: require recent password verification.
    require_step_up(
        &auth,
        now() / 1000,
        "deleting a vault requires recent password verification; call /auth/step-up and retry",
    )?;
    // Tombstone the coordinator first so a transient DO failure never leaves
    // D1 marked deleted while R2 blobs and used_bytes remain stranded forever.
    let mut notified = false;
    for _ in 0..3 {
        match do_internal_json(env, vault_id, Method::Post, "/_internal/vault-delete", None).await {
            Ok(resp) if resp.status_code() < 400 => {
                notified = true;
                break;
            }
            _ => {}
        }
    }
    if !notified {
        log_event(
            "vault_delete_notify_failed",
            json!({ "vault_id": vault_id }),
        );
        return Err(ApiError::internal(
            "failed to tombstone vault coordinator; retry deletion",
        ));
    }
    let db = env.d1("DB").map_err(db_err)?;
    db_run(
        &db,
        "UPDATE vaults SET deleted_at = ?1 WHERE id = ?2",
        &[ji(now()), js(vault_id)],
    )
    .await?;
    let _ = db_run(
        &db,
        "DELETE FROM quota_reservations WHERE vault_id = ?1",
        &[js(vault_id)],
    )
    .await;
    Ok(json_response(&json!({ "status": "deleting" }), 202))
}

pub(super) async fn issue_sync_token(
    req: Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    let ttl = sync_token_ttl_seconds(env);
    let socket_auth = socket_auth_seconds(env);
    let now = now();
    let claims = Claims {
        sub: auth.user_id.clone(),
        sid: auth.session_id.clone(),
        dev: auth.device_id.clone(),
        typ: "sync".into(),
        iat: now / 1000,
        exp: now / 1000 + ttl,
        vlt: Some(vault_id.to_string()),
        jti: Some(new_id("jti")),
        step_up_at: None,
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
            recovery_wrapped_vault_key: None,
            recovery_wrap_nonce: None,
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

    #[test]
    fn key_envelope_recovery_pair_validation() {
        let mut ok = envelope();
        ok.recovery_wrapped_vault_key = Some(crate::util::b64u_encode(&[5u8; 48]));
        ok.recovery_wrap_nonce = Some(crate::util::b64u_encode(&[6u8; 24]));
        assert!(validate_key_envelope(&ok).is_ok());

        let mut half_key = envelope();
        half_key.recovery_wrapped_vault_key = Some(crate::util::b64u_encode(&[5u8; 48]));
        assert!(validate_key_envelope(&half_key).is_err());

        let mut half_nonce = envelope();
        half_nonce.recovery_wrap_nonce = Some(crate::util::b64u_encode(&[6u8; 24]));
        assert!(validate_key_envelope(&half_nonce).is_err());

        let mut wrong_len = envelope();
        wrong_len.recovery_wrapped_vault_key = Some(crate::util::b64u_encode(&[5u8; 32]));
        wrong_len.recovery_wrap_nonce = Some(crate::util::b64u_encode(&[6u8; 24]));
        assert!(validate_key_envelope(&wrong_len).is_err());
    }
}
