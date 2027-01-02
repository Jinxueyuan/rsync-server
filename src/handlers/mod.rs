use crate::auth::*;
use crate::config::*;
use crate::error::{empty_response, json_response, ApiError, ApiResult};
use crate::models::*;
use crate::util::*;
use serde::Deserialize;
use serde_json::{json, Value};
use worker::wasm_bindgen::JsValue;
use worker::*;

mod admin;
mod auth;
mod blobs;
mod vaults;

use admin::*;
use auth::*;
use blobs::*;
use vaults::*;

/// Well-formed PBKDF2 hash of a random non-password, used to equalize login
/// timing for unregistered emails.
const DUMMY_PASSWORD_HASH: &str =
    "pbkdf2_sha256$600000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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
    let bytes = read_body_limited(req, MAX_JSON_BODY_BYTES).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if text.trim().is_empty() {
        return Err(ApiError::bad_request("request body is required"));
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

async fn parse_optional_body<T: for<'de> Deserialize<'de> + Default>(
    req: &mut Request,
) -> ApiResult<T> {
    let bytes = read_body_limited(req, MAX_OPTIONAL_BODY_BYTES).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if text.trim().is_empty() {
        return Ok(T::default());
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(format!("database error: {e}"))
}

/// D1 query helpers: one call instead of prepare/bind/map_err chains.
async fn db_first<T: for<'de> Deserialize<'de>>(
    db: &d1::D1Database,
    sql: &str,
    binds: &[JsValue],
) -> ApiResult<Option<T>> {
    db.prepare(sql)
        .bind(binds)
        .map_err(db_err)?
        .first::<T>(None)
        .await
        .map_err(db_err)
}

async fn db_all<T: for<'de> Deserialize<'de>>(
    db: &d1::D1Database,
    sql: &str,
    binds: &[JsValue],
) -> ApiResult<Vec<T>> {
    db.prepare(sql)
        .bind(binds)
        .map_err(db_err)?
        .all()
        .await
        .map_err(db_err)?
        .results::<T>()
        .map_err(db_err)
}

async fn db_run(db: &d1::D1Database, sql: &str, binds: &[JsValue]) -> ApiResult<d1::D1Result> {
    db.prepare(sql)
        .bind(binds)
        .map_err(db_err)?
        .run()
        .await
        .map_err(db_err)
}

fn client_ip(req: &Request) -> String {
    req.headers()
        .get("CF-Connecting-IP")
        .ok()
        .flatten()
        .filter(|v| !v.trim().is_empty())
        .map(|v| normalize_ip_for_limit(&v))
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
    let row = db_first::<CountRow>(
        db,
        "INSERT INTO auth_rate_limits (key, window_start, count) VALUES (?1, ?2, 1) \
             ON CONFLICT(key) DO UPDATE SET \
               count = CASE WHEN window_start = ?2 THEN count + 1 ELSE 1 END, \
               window_start = ?2 \
             RETURNING count",
        &[js(key), ji(window_start)],
    )
    .await?;
    let count = row.map(|r| r.count).unwrap_or(1);
    if count == 1 {
        // Opportunistic cleanup so the table cannot grow without bound
        // under IP rotation.
        let _ = db_run(
            db,
            "DELETE FROM auth_rate_limits WHERE window_start < ?1",
            &[ji(now - 86_400_000)],
        )
        .await;
    }
    if count > limit {
        log_event(
            "rate_limited",
            json!({ "limit": limit, "window_ms": window_ms }),
        );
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
        (Method::Post, ["auth", "step-up"]) => step_up(req, env).await,
        (Method::Post, ["auth", "verify-email"]) => verify_email(req, env).await,
        (Method::Post, ["auth", "resend-verification"]) => resend_verification(req, env).await,
        (Method::Post, ["auth", "forgot-password"]) => forgot_password(req, env).await,
        (Method::Post, ["auth", "reset-password"]) => reset_password(req, env).await,
        (Method::Get, ["auth", "sessions"]) => list_sessions(req, env).await,
        (Method::Get, ["health"]) => health(env).await,
        (Method::Get, ["admin", "stats"]) => admin_stats(req, env).await,
        (Method::Get, ["admin", "users"]) => admin_users(req, env).await,
        (Method::Patch, ["admin", "users", user_id]) => admin_patch_user(req, env, user_id).await,
        (Method::Get, ["admin", "export"]) => admin_export(req, env).await,
        (Method::Get, ["config"]) => {
            // Public deployer config so clients need no build-time site key:
            // the Turnstile site key is public by design. Null when unset
            // (local dev bypass or Turnstile not configured).
            let site_key = env_str(env, "TURNSTILE_SITE_KEY", "");
            Ok(json_response(
                &json!({
                    "turnstile_site_key": if site_key.is_empty() { Value::Null } else { json!(site_key) },
                    "email_verification_enabled": email_configured(env),
                    "registration_enabled": registration_open(env),
                }),
                200,
            ))
        }
        (Method::Delete, ["auth", "sessions", session_id]) => {
            revoke_session(req, env, session_id).await
        }
        (Method::Get, ["dashboard", "vaults"]) => dashboard_vaults(req, env).await,
        (Method::Post, ["vaults"]) => create_vault(req, env).await,
        (Method::Get, ["vaults", vault_id, "key-envelope"]) => {
            get_key_envelope(req, env, vault_id).await
        }
        (Method::Put, ["vaults", vault_id, "key-envelope"]) => {
            put_key_envelope(req, env, vault_id).await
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
            forward_to_do(req, env, vault_id, None, None).await
        }
        (m, [prefix, vault_id, tail @ ..]) if *prefix == "vaults" && !tail.is_empty() => {
            validate_vault_id(vault_id)?;
            let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
            let allowed = match (&m, tail) {
                (Method::Post, [a]) => *a == "commits",
                (Method::Get, [a]) => *a == "changes" || *a == "deleted" || *a == "snapshot",
                (Method::Get, [a, _, c]) => *a == "files" && *c == "versions",
                (Method::Post, [a, _, c]) => *a == "files" && *c == "restore",
                (Method::Post, [a, b]) => *a == "history" && *b == "purge",
                (Method::Get, [a, b]) => *a == "history" && *b == "purge-status",
                _ => false,
            };
            if !allowed {
                return Err(ApiError::not_found("route not found"));
            }
            // Web dashboard sessions may inspect purge status and run
            // vault-wide history purges (not per-file history, enforced in
            // the DO). All other sync data-plane routes remain native-only.
            let web_allowed = (m == Method::Post && tail == ["history", "purge"])
                || (m == Method::Get && tail == ["history", "purge-status"]);
            if !web_allowed {
                auth.require_native()?;
            }
            // Irreversible history purge requires a freshly issued access
            // token (step-up): a long-lived stolen token alone is not
            // enough. Clients refresh and retry on step_up_required.
            if tail == ["history", "purge"] {
                require_step_up(
                    &auth,
                    now() / 1000,
                    "history purge requires recent password verification; call /auth/step-up and retry",
                )?;
            }
            forward_to_do(
                req,
                env,
                vault_id,
                Some(&auth.device_id),
                Some(&auth.platform),
            )
            .await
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
