use super::super::*;

pub(in crate::handlers) fn email_configured(env: &Env) -> bool {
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

fn public_base_url(env: &Env, req: &Request) -> String {
    let configured = env_str(env, "PUBLIC_BASE_URL", "");
    let trimmed = configured.trim().trim_end_matches('/');
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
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
    if let Err(e) = db_run(
        db,
        "DELETE FROM email_tokens WHERE expires_at < ?1",
        &[ji(now - EMAIL_TOKEN_CLEANUP_GRACE_MS)],
    )
    .await
    {
        console_error!("email_tokens cleanup failed: {e:?}");
    }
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

pub(super) async fn send_verification_email(
    env: &Env,
    db: &d1::D1Database,
    req: &Request,
    user_id: &str,
    email: &str,
) -> ApiResult<()> {
    let token = issue_email_token(db, user_id, "verify", 24 * 3_600_000).await?;
    let link = format!("{}/verify-email?token={}", public_base_url(env, req), token);
    send_email(
        env,
        email,
        "Verify your email",
        &format!("Welcome. Verify your email address within 24 hours:\n\n{link}\n"),
    )
    .await
}

pub(in crate::handlers) async fn verify_email(mut req: Request, env: &Env) -> ApiResult<Response> {
    check_origin_if_present(&req)?;
    let body: VerifyEmailRequest = parse_body(&mut req).await?;
    let db = env.d1("DB").map_err(db_err)?;
    check_rate_limit(
        &db,
        &format!("verify-ip:{}", sha256_hex(client_ip(&req).as_bytes())),
        30,
        3_600_000,
    )
    .await?;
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

pub(in crate::handlers) async fn resend_verification(
    mut req: Request,
    env: &Env,
) -> ApiResult<Response> {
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

pub(in crate::handlers) async fn forgot_password(
    mut req: Request,
    env: &Env,
) -> ApiResult<Response> {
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
                let link = format!(
                    "{}/reset-password?token={}",
                    public_base_url(env, &req),
                    token
                );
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

pub(in crate::handlers) async fn reset_password(
    mut req: Request,
    env: &Env,
) -> ApiResult<Response> {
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
        "UPDATE users SET password_hash = ?1, email_verified_at = COALESCE(email_verified_at, ?2), updated_at = ?2 WHERE id = ?3",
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
    let session_ids: Vec<String> = sessions.into_iter().map(|s| s.id).collect();
    close_sessions_websockets(env, &db, &user_id, &session_ids).await;
    Ok(json_response(&json!({ "status": "password_reset" }), 200))
}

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
