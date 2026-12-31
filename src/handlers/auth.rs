use super::*;

/// Validate the device fields shared by register/login; returns the trimmed
/// device name.
fn validate_device(body: &AuthRequest) -> ApiResult<String> {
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
    Ok(device_name)
}

/// Prepare a new session row insert plus its refresh token. The caller runs
/// the statement (register batches it with the user insert for atomicity).
fn prepare_session(
    db: &d1::D1Database,
    user_id: &str,
    body: &AuthRequest,
    device_name: &str,
    now: i64,
) -> ApiResult<(String, String, d1::D1PreparedStatement)> {
    let session_id = new_id("ses");
    let refresh_token = new_refresh_token();
    let stmt = db
        .prepare(
            "INSERT INTO sessions (id, user_id, device_id, device_name, platform, refresh_token_hash, \
             expires_at, last_active_at, revoked_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
        )
        .bind(&[
            js(&session_id),
            js(user_id),
            js(&body.device_id),
            js(device_name),
            js(&body.platform),
            js(&refresh_token_hash(&refresh_token)),
            ji(now + REFRESH_TTL_SECONDS * 1000),
            ji(now),
            ji(now),
        ])
        .map_err(db_err)?;
    Ok((session_id, refresh_token, stmt))
}

/// Build the register/login success response: access JWT plus payload, with
/// tokens in cookies instead of the body for web clients.
#[allow(clippy::too_many_arguments)]
fn session_response(
    env: &Env,
    user_id: &str,
    email: &str,
    quota_bytes: i64,
    session_id: &str,
    refresh_token: &str,
    body: &AuthRequest,
    now: i64,
    status: u16,
) -> ApiResult<Response> {
    let claims = Claims {
        sub: user_id.to_string(),
        sid: session_id.to_string(),
        dev: body.device_id.clone(),
        typ: "access".into(),
        iat: now / 1000,
        exp: now / 1000 + ACCESS_TTL_SECONDS,
        vlt: None,
    };
    let access_token = sign_jwt(&jwt_secret(env)?, &claims)?;
    let is_web = body.platform == "web";
    let payload = auth_payload(
        user_id,
        email,
        quota_bytes,
        session_id,
        &access_token,
        refresh_token,
        is_web,
    );
    let mut resp = json_response(&payload, status);
    if is_web {
        set_auth_cookies(resp.headers_mut(), &access_token, refresh_token);
    }
    Ok(resp)
}

pub(super) async fn register(mut req: Request, env: &Env) -> ApiResult<Response> {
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
    let device_name = validate_device(&body)?;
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
    let quota = DEFAULT_QUOTA_BYTES;
    let (session_id, refresh_token, session_stmt) =
        prepare_session(&db, &user_id, &body, &device_name, now)?;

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
        session_stmt,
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

    session_response(
        env,
        &user_id,
        &email,
        quota,
        &session_id,
        &refresh_token,
        &body,
        now,
        201,
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct EmailRow {
    #[allow(dead_code)]
    id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UserRow {
    id: String,
    email: String,
    password_hash: String,
    quota_bytes: i64,
}

pub(super) async fn login(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: AuthRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    let device_name = validate_device(&body)?;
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
    let (session_id, refresh_token, session_stmt) =
        prepare_session(&db, &user.id, &body, &device_name, now)?;
    session_stmt.run().await.map_err(db_err)?;
    session_response(
        env,
        &user.id,
        &user.email,
        user.quota_bytes,
        &session_id,
        &refresh_token,
        &body,
        now,
        200,
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct SessionRow {
    id: String,
    user_id: String,
    device_id: String,
    platform: String,
    expires_at: i64,
    revoked_at: Option<i64>,
}

pub(super) async fn refresh(mut req: Request, env: &Env) -> ApiResult<Response> {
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
            .prepare(
                "SELECT session_id, rotated_at FROM refresh_token_history WHERE token_hash = ?1",
            )
            .bind(&[js(&token_hash)])
            .map_err(db_err)?
            .first::<HistoryRow>(None)
            .await
            .map_err(db_err)?;
        if let Some(h) = hist {
            if now - h.rotated_at <= REFRESH_REPLAY_GRACE_MS {
                return Err(ApiError::conflict(
                    "refresh token was already rotated; retry with the newest token",
                ));
            }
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
pub(super) struct HistoryRow {
    session_id: String,
    rotated_at: i64,
}

pub(super) async fn logout(mut req: Request, env: &Env) -> ApiResult<Response> {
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
pub(super) struct IdRow {
    id: String,
}

pub(super) async fn list_sessions(req: Request, env: &Env) -> ApiResult<Response> {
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
pub(super) struct SessionItemRow {
    id: String,
    device_id: String,
    device_name: String,
    platform: String,
    last_active_at: i64,
    created_at: i64,
}

pub(super) async fn revoke_session(
    req: Request,
    env: &Env,
    session_id: &str,
) -> ApiResult<Response> {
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
pub(super) struct OwnedSessionRow {
    #[allow(dead_code)]
    id: String,
    user_id: String,
}

// ---------------------------------------------------------------------------
// Vault handlers
// ---------------------------------------------------------------------------
