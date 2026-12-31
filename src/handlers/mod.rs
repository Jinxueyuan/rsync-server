use crate::auth::*;
use crate::error::{empty_response, json_response, ApiError, ApiResult};
use crate::models::*;
use crate::util::*;
use serde::Deserialize;
use serde_json::{json, Value};
use worker::wasm_bindgen::JsValue;
use worker::*;

mod auth;
mod blobs;
mod vaults;

use auth::*;
use blobs::*;
use vaults::*;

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
