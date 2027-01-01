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
        jti: None,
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

// ---------------------------------------------------------------------------
// Email verification / password reset (Resend or Brevo)
// ---------------------------------------------------------------------------

/// Email flows are active only when the deployer configured a mail
/// provider (Resend or Brevo) plus EMAIL_FROM. Without it, registration
/// auto-verifies and behavior is unchanged, so self-hosters without a
/// mail provider are not locked out. Brevo accepts free public domains
/// that Resend rejects, which matters for zero-cost self-hosting.
/// Registration gate for self-hosters. `ALLOW_REGISTRATION=false` closes
/// sign-ups entirely; a non-empty `ALLOWED_EMAILS` (comma-separated)
/// restricts registration to those addresses and auto-verifies them, so a
/// private deployment needs no working mail delivery. Unset = open.
pub(super) fn registration_open(env: &Env) -> bool {
    !matches!(
        env_str(env, "ALLOW_REGISTRATION", "true")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "false" | "0" | "no"
    )
}

pub(super) fn email_allowlisted(env: &Env, email: &str) -> bool {
    env_str(env, "ALLOWED_EMAILS", "")
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .any(|e| !e.is_empty() && e == email)
}

fn allowlist_configured(env: &Env) -> bool {
    env_str(env, "ALLOWED_EMAILS", "")
        .split(',')
        .any(|e| !e.trim().is_empty())
}

pub(super) fn email_configured(env: &Env) -> bool {
    let has_key = !env_str(env, "RESEND_API_KEY", "").is_empty()
        || !env_str(env, "BREVO_API_KEY", "").is_empty();
    has_key && !env_str(env, "EMAIL_FROM", "").is_empty()
}

/// Split an EMAIL_FROM value ("Name <addr@example.com>" or a bare
/// address) into (name, address). Brevo wants them as separate fields;
/// Resend takes the combined string.
fn parse_email_from(from: &str) -> (Option<String>, String) {
    let from = from.trim();
    if let Some(open) = from.rfind('<') {
        if from.ends_with('>') {
            let name = from[..open].trim().trim_matches('"').trim();
            let addr = from[open + 1..from.len() - 1].trim();
            if !addr.is_empty() {
                return (
                    (!name.is_empty()).then(|| name.to_string()),
                    addr.to_string(),
                );
            }
        }
    }
    (None, from.to_string())
}

fn request_origin(req: &Request) -> String {
    match req.url() {
        Ok(url) => {
            let host = url.host_str().unwrap_or("localhost");
            match url.port() {
                Some(p) => format!("{}://{}:{}", url.scheme(), host, p),
                None => format!("{}://{}", url.scheme(), host),
            }
        }
        Err(_) => String::new(),
    }
}

async fn send_email(env: &Env, to: &str, subject: &str, text: &str) -> ApiResult<()> {
    let from = env_str(env, "EMAIL_FROM", "");
    let resend_key = env_str(env, "RESEND_API_KEY", "");
    let brevo_key = env_str(env, "BREVO_API_KEY", "");
    // Resend wins when both are set, so existing deployments are
    // unaffected by adding a Brevo key.
    let (url, payload, auth_header) = if !resend_key.is_empty() {
        (
            "https://api.resend.com/emails",
            json!({
                "from": from,
                "to": [to],
                "subject": subject,
                "text": text,
            }),
            ("Authorization", format!("Bearer {resend_key}")),
        )
    } else {
        let (name, addr) = parse_email_from(&from);
        let mut sender = json!({ "email": addr });
        if let Some(name) = name {
            sender["name"] = json!(name);
        }
        (
            "https://api.brevo.com/v3/smtp/email",
            json!({
                "sender": sender,
                "to": [{ "email": to }],
                "subject": subject,
                "textContent": text,
            }),
            ("api-key", brevo_key),
        )
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    let headers = Headers::new();
    headers.set("Content-Type", "application/json").ok();
    headers.set(auth_header.0, &auth_header.1).ok();
    init.with_headers(headers);
    init.with_body(Some(JsValue::from_str(&payload.to_string())));
    let request = Request::new_with_init(url, &init)
        .map_err(|e| ApiError::internal(format!("build email request: {e}")))?;
    let resp = Fetch::Request(request)
        .send()
        .await
        .map_err(|e| ApiError::internal(format!("send email: {e}")))?;
    if resp.status_code() >= 400 {
        return Err(ApiError::internal(format!(
            "email provider returned {}",
            resp.status_code()
        )));
    }
    Ok(())
}

/// Issue a one-time email token; only its SHA-256 hash is stored.
async fn issue_email_token(
    db: &d1::D1Database,
    user_id: &str,
    purpose: &str,
    ttl_ms: i64,
) -> ApiResult<String> {
    let token = b64u_encode(&random_bytes(32));
    let now = now();
    db_run(
        db,
        "INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at, used_at, created_at) \
         VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
        &[
            js(&sha256_hex(token.as_bytes())),
            js(user_id),
            js(purpose),
            ji(now + ttl_ms),
            ji(now),
        ],
    )
    .await?;
    Ok(token)
}

/// Consume a token exactly once (CAS on used_at); returns the user id.
async fn consume_email_token(
    db: &d1::D1Database,
    token: &str,
    purpose: &str,
) -> ApiResult<Option<String>> {
    #[derive(Deserialize)]
    struct Row {
        user_id: String,
    }
    let row = db_first::<Row>(
        db,
        "UPDATE email_tokens SET used_at = ?1 \
         WHERE token_hash = ?2 AND purpose = ?3 AND used_at IS NULL AND expires_at > ?1 \
         RETURNING user_id",
        &[ji(now()), js(&sha256_hex(token.as_bytes())), js(purpose)],
    )
    .await?;
    Ok(row.map(|r| r.user_id))
}

async fn send_verification_email(
    env: &Env,
    db: &d1::D1Database,
    req: &Request,
    user_id: &str,
    email: &str,
) -> ApiResult<()> {
    let token = issue_email_token(db, user_id, "verify", 24 * 3_600_000).await?;
    let link = format!("{}/verify-email?token={}", request_origin(req), token);
    send_email(
        env,
        email,
        "Verify your email",
        &format!("Welcome. Verify your email address within 24 hours:\n\n{link}\n"),
    )
    .await
}

pub(super) async fn verify_email(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: VerifyEmailRequest = parse_body(&mut req).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let user_id = consume_email_token(&db, &body.token, "verify").await?;
    let Some(user_id) = user_id else {
        return Err(ApiError::bad_request("invalid or expired token"));
    };
    db_run(
        &db,
        "UPDATE users SET email_verified_at = ?1 WHERE id = ?2 AND email_verified_at IS NULL",
        &[ji(now()), js(&user_id)],
    )
    .await?;
    Ok(json_response(&json!({ "status": "verified" }), 200))
}

pub(super) async fn resend_verification(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: ResendVerificationRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("resend-ip:{}", sha256_hex(client_ip(&req).as_bytes())),
        10,
        3_600_000,
    )
    .await?;
    check_rate_limit(
        &db,
        &format!("resend-email:{}", sha256_hex(email.as_bytes())),
        5,
        3_600_000,
    )
    .await?;
    // Always the same response: do not reveal whether the account exists
    // or is already verified.
    if email_configured(env) {
        #[derive(Deserialize)]
        struct Row {
            id: String,
            email_verified_at: Option<i64>,
        }
        if let Ok(Some(user)) = db_first::<Row>(
            &db,
            "SELECT id, email_verified_at FROM users WHERE email = ?1",
            &[js(&email)],
        )
        .await
        {
            if user.email_verified_at.is_none() {
                let _ = send_verification_email(env, &db, &req, &user.id, &email).await;
            }
        }
    }
    Ok(json_response(&json!({ "status": "ok" }), 200))
}

pub(super) async fn forgot_password(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: ForgotPasswordRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("forgot-ip:{}", sha256_hex(client_ip(&req).as_bytes())),
        20,
        3_600_000,
    )
    .await?;
    verify_turnstile(env, &req, &body.turnstile_token).await?;
    check_rate_limit(
        &db,
        &format!("forgot-email:{}", sha256_hex(email.as_bytes())),
        5,
        3_600_000,
    )
    .await?;
    if email_configured(env) {
        if let Ok(Some(user)) =
            db_first::<EmailRow>(&db, "SELECT id FROM users WHERE email = ?1", &[js(&email)]).await
        {
            if let Ok(token) = issue_email_token(&db, &user.id, "reset", 3_600_000).await {
                let link = format!("{}/reset-password?token={}", request_origin(&req), token);
                let _ = send_email(
                    env,
                    &email,
                    "Reset your password",
                    &format!(
                        "Reset your password within 1 hour:\n\n{link}\n\nIf you did not request this, ignore this email.\n"
                    ),
                )
                .await;
            }
        }
    }
    Ok(json_response(&json!({ "status": "ok" }), 200))
}

pub(super) async fn reset_password(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: ResetPasswordRequest = parse_body(&mut req).await?;
    if body.password.chars().count() < 12 || body.password.len() > 1024 {
        return Err(ApiError::bad_request(
            "password must be at least 12 characters and at most 1024 bytes",
        ));
    }
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("reset-ip:{}", sha256_hex(client_ip(&req).as_bytes())),
        20,
        3_600_000,
    )
    .await?;
    let user_id = consume_email_token(&db, &body.token, "reset").await?;
    let Some(user_id) = user_id else {
        return Err(ApiError::bad_request("invalid or expired token"));
    };
    let password_hash = hash_password(&body.password).await?;
    db_run(
        &db,
        "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
        &[js(&password_hash), ji(now()), js(&user_id)],
    )
    .await?;
    // Revoke every session and disconnect realtime clients: a reset is
    // often a response to account compromise.
    #[derive(Deserialize)]
    struct SessionIdRow {
        id: String,
    }
    let sessions = db_all::<SessionIdRow>(
        &db,
        "SELECT id FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL",
        &[js(&user_id)],
    )
    .await
    .unwrap_or_default();
    db_run(
        &db,
        "UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
        &[ji(now()), js(&user_id)],
    )
    .await?;
    for s in sessions {
        close_session_websockets(env, &db, &user_id, &s.id).await;
    }
    Ok(json_response(&json!({ "status": "password_reset" }), 200))
}

pub(super) async fn register(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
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
    // Cheap IP limit first so unauthenticated floods cannot amplify into
    // Turnstile siteverify calls.
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("register:{}", sha256_hex(client_ip(&req).as_bytes())),
        20,
        3_600_000,
    )
    .await?;
    verify_turnstile(env, &req, &body.turnstile_token).await?;
    let allowlisted = email_allowlisted(env, &email);
    if !registration_open(env) || (allowlist_configured(env) && !allowlisted) {
        return Err(ApiError::new(
            403,
            "registration_closed",
            "registration is closed on this server",
        ));
    }
    let existing =
        db_first::<EmailRow>(&db, "SELECT id FROM users WHERE email = ?1", &[js(&email)]).await?;
    if existing.is_some() {
        return Err(ApiError::new(
            409,
            "email_conflict",
            "email already registered",
        ));
    }

    let password_hash = hash_password(&body.password).await?;
    let now = now();
    let user_id = new_id("usr");
    let quota = DEFAULT_QUOTA_BYTES;
    let needs_verification = email_configured(env) && !allowlisted;
    let user_stmt = db
        .prepare(
            "INSERT INTO users (id, email, password_hash, quota_bytes, email_verified_at, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&[
            js(&user_id),
            js(&email),
            js(&password_hash),
            ji(quota),
            if needs_verification {
                JsValue::NULL
            } else {
                ji(now)
            },
            ji(now),
            ji(now),
        ])
        .map_err(db_err)?;
    // With email verification configured, no session is created until the
    // address is verified; otherwise registration logs in immediately.
    let (session_id, refresh_token, stmts) = if needs_verification {
        (String::new(), String::new(), vec![user_stmt])
    } else {
        let (session_id, refresh_token, session_stmt) =
            prepare_session(&db, &user_id, &body, &device_name, now)?;
        (session_id, refresh_token, vec![user_stmt, session_stmt])
    };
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

    if needs_verification {
        if let Err(e) = send_verification_email(env, &db, &req, &user_id, &email).await {
            // Roll back the unverified account if the mail provider failed so
            // the user is not stranded with 409 email_conflict on retry.
            let _ = db_run(
                &db,
                "DELETE FROM users WHERE id = ?1 AND email_verified_at IS NULL",
                &[js(&user_id)],
            )
            .await;
            return Err(e);
        }
        return Ok(json_response(
            &json!({ "status": "verification_required" }),
            201,
        ));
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
    email_verified_at: Option<i64>,
    disabled_at: Option<i64>,
}

pub(super) async fn login(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: AuthRequest = parse_body(&mut req).await?;
    let email = body.email.trim().to_lowercase();
    let device_name = validate_device(&body)?;
    if body.password.len() > 1024 {
        return Err(ApiError::unauthorized("invalid email or password"));
    }
    let db = env.d1("DB").map_err(db_err)?;
    let ip = client_ip(&req);
    check_rate_limit(
        &db,
        &format!("login-ip:{}", sha256_hex(ip.as_bytes())),
        60,
        600_000,
    )
    .await?;
    verify_turnstile(env, &req, &body.turnstile_token).await?;
    check_rate_limit(
        &db,
        &format!("login:{}", sha256_hex(format!("{ip}|{email}").as_bytes())),
        20,
        600_000,
    )
    .await?;
    // Per-account dimension: distributed credential stuffing against one
    // mailbox is capped regardless of source IP.
    check_rate_limit(
        &db,
        &format!("login-email:{}", sha256_hex(email.as_bytes())),
        100,
        3_600_000,
    )
    .await?;
    let user = db_first::<UserRow>(
        &db,
        "SELECT id, email, password_hash, quota_bytes, email_verified_at, disabled_at FROM users WHERE email = ?1",
        &[js(&email)],
    )
    .await?;
    let Some(user) = user else {
        // Run the same PBKDF2 work as a real account so response timing
        // does not reveal whether the email is registered.
        let _ = verify_password(&body.password, DUMMY_PASSWORD_HASH).await;
        return Err(ApiError::unauthorized("invalid email or password"));
    };
    if !verify_password(&body.password, &user.password_hash).await {
        return Err(ApiError::unauthorized("invalid email or password"));
    }
    // Only revealed after the password checks out, to avoid enumeration.
    if user.disabled_at.is_some() {
        return Err(ApiError::new(
            403,
            "account_disabled",
            "account is disabled",
        ));
    }
    if email_configured(env) && user.email_verified_at.is_none() {
        return Err(ApiError::new(
            403,
            "email_not_verified",
            "email address is not verified",
        ));
    }
    // Transparent hash upgrade when the stored iteration count is below
    // the current baseline.
    let db2 = env.d1("DB").map_err(db_err)?;
    if password_iterations(&user.password_hash) < PBKDF2_ITERATIONS {
        if let Ok(upgraded) = hash_password(&body.password).await {
            let _ = db_run(
                &db2,
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                &[js(&upgraded), js(&user.id)],
            )
            .await;
        }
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
    user_disabled_at: Option<i64>,
}

pub(super) async fn refresh(mut req: Request, env: &Env) -> ApiResult<Response> {
    {
        let db = env.d1("DB").map_err(db_err)?;
        check_rate_limit(
            &db,
            &format!("refresh:{}", sha256_hex(client_ip(&req).as_bytes())),
            60,
            600_000,
        )
        .await?;
    }
    let body: RefreshRequest = parse_optional_body(&mut req).await?;
    let cookie_refresh = get_cookie(&req, "refresh_token");
    let via_cookie =
        body.refresh_token.as_deref().unwrap_or("").is_empty() && cookie_refresh.is_some();
    if via_cookie && req.method() != Method::Get {
        // Origin check for cookie-authenticated web refresh.
        check_origin(&req)?;
    }
    let token = body
        .refresh_token
        .clone()
        .filter(|t| !t.is_empty())
        .or(cookie_refresh)
        .ok_or_else(|| ApiError::session_revoked("missing refresh token"))?;
    let token_hash = refresh_token_hash(&token);
    let db = env.d1("DB").map_err(db_err)?;

    let session = db_first::<SessionRow>(
        &db,
        "SELECT s.id, s.user_id, s.device_id, s.platform, s.expires_at, s.revoked_at, \
                u.disabled_at AS user_disabled_at \
             FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.refresh_token_hash = ?1",
        &[js(&token_hash)],
    )
    .await?;

    let now = now();
    let Some(session) = session else {
        // Detect replay of an already rotated refresh token.
        let hist = db_first::<HistoryRow>(
            &db,
            "SELECT session_id, rotated_at FROM refresh_token_history WHERE token_hash = ?1",
            &[js(&token_hash)],
        )
        .await?;
        if let Some(h) = hist {
            if now - h.rotated_at <= REFRESH_REPLAY_GRACE_MS {
                return Err(ApiError::conflict(
                    "refresh token was already rotated; retry with the newest token",
                ));
            }
            log_event(
                "refresh_replay_revoked",
                json!({ "session_id": h.session_id }),
            );
            db_run(
                &db,
                "UPDATE sessions SET revoked_at = ?1, security_event = 'refresh_replay_revoked' \
                 WHERE id = ?2 AND revoked_at IS NULL",
                &[ji(now), js(&h.session_id)],
            )
            .await?;
        }
        return Err(ApiError::session_revoked("refresh token invalid or reused"));
    };
    if session.revoked_at.is_some() || session.expires_at <= now {
        return Err(ApiError::session_revoked("session revoked or expired"));
    }
    if session.user_disabled_at.is_some() {
        return Err(ApiError::new(
            403,
            "account_disabled",
            "account is disabled",
        ));
    }

    let new_refresh = new_refresh_token();
    let new_hash = refresh_token_hash(&new_refresh);
    // Compare-and-swap on the old hash: two concurrent refreshes of the same
    // token must not both succeed (the loser would later look like a replay
    // and get the whole session revoked).
    // History insert + CAS in one D1 batch (transactional): a concurrent
    // duplicate can never observe the rotated hash without the history row
    // (which would make it look like a replay and revoke the session).
    let stmts = vec![
        db.prepare(
            "INSERT OR REPLACE INTO refresh_token_history (token_hash, session_id, rotated_at) \
             VALUES (?1, ?2, ?3)",
        )
        .bind(&[js(&token_hash), js(&session.id), ji(now)])
        .map_err(db_err)?,
        db.prepare(
            "UPDATE sessions SET refresh_token_hash = ?1, last_active_at = ?2 \
             WHERE id = ?3 AND refresh_token_hash = ?4 AND revoked_at IS NULL AND expires_at > ?2",
        )
        .bind(&[js(&new_hash), ji(now), js(&session.id), js(&token_hash)])
        .map_err(db_err)?,
    ];
    let results = db.batch(stmts).await.map_err(db_err)?;
    let changed = results
        .get(1)
        .and_then(|r| r.meta().ok().flatten())
        .and_then(|m| m.changes)
        .unwrap_or(0);
    if changed == 0 {
        // Concurrent duplicate refresh, not a later replay: do not revoke.
        return Err(ApiError::conflict(
            "refresh token was already rotated; retry with the newest token",
        ));
    }

    let secret = jwt_secret(env)?;
    let claims = Claims {
        sub: session.user_id.clone(),
        sid: session.id.clone(),
        dev: session.device_id.clone(),
        typ: "access".into(),
        iat: now / 1000,
        exp: now / 1000 + ACCESS_TTL_SECONDS,
        vlt: None,
        jti: None,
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

/// Best-effort: close the session's websockets in every vault DO so
/// revocation/logout disconnects realtime clients immediately.
pub(super) async fn close_session_websockets(
    env: &Env,
    db: &d1::D1Database,
    user_id: &str,
    session_id: &str,
) {
    #[derive(Deserialize)]
    struct VaultIdRow {
        id: String,
    }
    let vaults = db_all::<VaultIdRow>(
        db,
        "SELECT id FROM vaults WHERE user_id = ?1 AND deleted_at IS NULL",
        &[js(user_id)],
    )
    .await
    .unwrap_or_default();
    for v in vaults {
        let _ = do_internal_json(
            env,
            &v.id,
            Method::Post,
            "/_internal/close-session",
            Some(&json!({ "session_id": session_id })),
        )
        .await;
    }
}

pub(super) async fn logout(mut req: Request, env: &Env) -> ApiResult<Response> {
    let body: LogoutRequest = parse_optional_body(&mut req).await.unwrap_or_default();
    let cookie_refresh = get_cookie(&req, "refresh_token");
    if cookie_refresh.is_some() || get_cookie(&req, "access_token").is_some() {
        // Cookie based web logout must pass CSRF origin check.
        {
            // Even with an Authorization header: cookie presence means a
            // browser context, so CSRF rules apply.
            check_origin(&req)?;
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
            let row = db_first::<IdRow>(
                &db,
                "SELECT id FROM sessions WHERE refresh_token_hash = ?1",
                &[js(&hash)],
            )
            .await?;
            session_id = row.map(|r| r.id);
        }
    }
    if let Some(sid) = session_id {
        let now = now();
        db_run(
            &db,
            "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            &[ji(now), js(&sid)],
        )
        .await?;
        #[derive(Deserialize)]
        struct OwnerRow {
            user_id: String,
        }
        if let Ok(Some(owner)) = db_first::<OwnerRow>(
            &db,
            "SELECT user_id FROM sessions WHERE id = ?1",
            &[js(&sid)],
        )
        .await
        {
            close_session_websockets(env, &db, &owner.user_id, &sid).await;
        }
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
    let rows = db_all::<SessionItemRow>(
        &db,
        "SELECT id, device_id, device_name, platform, last_active_at, created_at, security_event \
             FROM sessions WHERE user_id = ?1 AND expires_at > ?2 \
             AND (revoked_at IS NULL OR security_event IS NOT NULL) \
             ORDER BY last_active_at DESC LIMIT 100",
        &[js(&auth.user_id), ji(now())],
    )
    .await?;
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
                "security_event": r.security_event,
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
    security_event: Option<String>,
}

pub(super) async fn revoke_session(
    req: Request,
    env: &Env,
    session_id: &str,
) -> ApiResult<Response> {
    let auth = authenticate(&req, env).await?;
    let db = env.d1("DB").map_err(db_err)?;
    let row = db_first::<OwnedSessionRow>(
        &db,
        "SELECT id, user_id FROM sessions WHERE id = ?1",
        &[js(session_id)],
    )
    .await?;
    let Some(row) = row else {
        return Err(ApiError::not_found("session not found"));
    };
    if row.user_id != auth.user_id {
        return Err(ApiError::not_found("session not found"));
    }
    db_run(
        &db,
        "UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
        &[ji(now()), js(session_id)],
    )
    .await?;
    close_session_websockets(env, &db, &auth.user_id, session_id).await;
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

#[cfg(test)]
mod tests {
    use super::parse_email_from;

    #[test]
    fn parse_email_from_forms() {
        assert_eq!(
            parse_email_from("rsync <noreply@example.com>"),
            (Some("rsync".to_string()), "noreply@example.com".to_string())
        );
        assert_eq!(
            parse_email_from("noreply@example.com"),
            (None, "noreply@example.com".to_string())
        );
        assert_eq!(
            parse_email_from("\"My App\" <a@b.co>"),
            (Some("My App".to_string()), "a@b.co".to_string())
        );
        assert_eq!(parse_email_from("<a@b.co>"), (None, "a@b.co".to_string()));
    }
}
