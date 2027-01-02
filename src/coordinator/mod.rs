use crate::auth::{jwt_secret, socket_auth_seconds, verify_jwt};
use crate::config::*;
use crate::error::{json_response, ApiError, ApiResult};
use crate::models::*;
use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use worker::wasm_bindgen::JsValue;
use worker::*;
use worker::{SqlStorage, SqlStorageValue};

mod commit;
mod gc;
mod handlers;
mod purge;
mod stats;

use commit::*;
use purge::*;
use stats::*;

const HEARTBEAT_REQUEST: &str = "{\"type\":\"heartbeat\",\"requestId\":\"heartbeat\"}";
const HEARTBEAT_RESPONSE: &str = "{\"type\":\"heartbeat_ack\",\"requestId\":\"heartbeat\"}";

fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}

fn ji(v: i64) -> JsValue {
    JsValue::from_f64(v as f64)
}

fn sv_i(v: i64) -> SqlStorageValue {
    SqlStorageValue::Integer(v)
}

fn sv_s(s: &str) -> SqlStorageValue {
    SqlStorageValue::String(s.to_string())
}

fn sql_exec(sql: &SqlStorage, query: &str, binds: Vec<SqlStorageValue>) -> Result<SqlCursor> {
    if binds.is_empty() {
        sql.exec(query, None::<Vec<SqlStorageValue>>)
    } else {
        sql.exec(query, Some(binds))
    }
}

fn sql_query<T: for<'de> Deserialize<'de>>(
    sql: &SqlStorage,
    query: &str,
    binds: Vec<SqlStorageValue>,
) -> Result<Vec<T>> {
    sql_exec(sql, query, binds)?.to_array::<T>()
}

fn sql_one<T: for<'de> Deserialize<'de>>(
    sql: &SqlStorage,
    query: &str,
    binds: Vec<SqlStorageValue>,
) -> Result<Option<T>> {
    Ok(sql_query(sql, query, binds)?.into_iter().next())
}

fn scalar_i64(sql: &SqlStorage, query: &str, binds: Vec<SqlStorageValue>) -> Result<i64> {
    #[derive(Deserialize)]
    struct V {
        v: i64,
    }
    Ok(sql_one::<V>(sql, query, binds)?.map(|r| r.v).unwrap_or(0))
}

fn kv_set(sql: &SqlStorage, key: &str, value: &str) -> Result<()> {
    sql_exec(
        sql,
        "INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        vec![sv_s(key), sv_s(value)],
    )?;
    Ok(())
}

fn kv_get(sql: &SqlStorage, key: &str) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct V {
        v: String,
    }
    Ok(sql_one::<V>(sql, "SELECT v FROM kv WHERE k = ?", vec![sv_s(key)])?.map(|r| r.v))
}

fn latest_cursor(sql: &SqlStorage) -> i64 {
    scalar_i64(
        sql,
        "SELECT COALESCE(MAX(cursor), 0) AS v FROM changelog",
        vec![],
    )
    .unwrap_or(0)
}

/// Run `f` inside a synchronous DO SQLite transaction. An ApiError from `f`
/// rolls the transaction back and is returned as-is; infrastructure failures
/// become a 500. Replaces the Rc<RefCell> error/result plumbing each handler
/// used to repeat around transaction_sync.
fn run_tx<T>(storage: &Storage, label: &str, f: impl FnOnce() -> ApiResult<T>) -> ApiResult<T> {
    let result_cell: Rc<RefCell<Option<ApiResult<T>>>> = Rc::new(RefCell::new(None));
    let rc = result_cell.clone();
    let tx_res = storage.transaction_sync(move || match f() {
        Ok(value) => {
            *rc.borrow_mut() = Some(Ok(value));
            Ok(())
        }
        Err(e) => {
            *rc.borrow_mut() = Some(Err(e));
            Err(Error::RustError("rolled back".into()))
        }
    });
    let result = result_cell.borrow_mut().take();
    match result {
        Some(result) => result,
        None => Err(ApiError::internal(format!(
            "{label} transaction failed: {}",
            tx_res.err().map(|e| e.to_string()).unwrap_or_default()
        ))),
    }
}

fn parse_chunks(chunks_json: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(chunks_json).unwrap_or_default()
}

fn validate_b64u_field(value: &str, field: &str) -> ApiResult<()> {
    if !is_valid_b64u(value) {
        return Err(ApiError::bad_request(format!(
            "{} must be base64url encoded",
            field
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SQLite rows
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
struct FileRow {
    file_id: String,
    encrypted_path: String,
    path_hash: String,
    encrypted_meta: String,
    current_version_id: String,
    revision: i64,
    ciphertext_bytes: i64,
}

/// Column list matching VersionRow, shared by every version SELECT.
const VERSION_COLUMNS: &str = "version_id, revision, encrypted_path, path_hash, encrypted_meta, \
    ciphertext_bytes, chunks_json, device_id, is_deleted, created_at";

#[derive(Debug, Clone, Deserialize)]
struct VersionRow {
    version_id: String,
    revision: i64,
    encrypted_path: String,
    path_hash: String,
    encrypted_meta: String,
    ciphertext_bytes: i64,
    chunks_json: String,
    device_id: String,
    is_deleted: i64,
    created_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct BlobRow {
    hash: String,
    size_bytes: i64,
    ref_count: i64,
    orphaned_at: Option<i64>,
    deleting_at: Option<i64>,
    #[allow(dead_code)]
    created_at: i64,
    #[serde(default)]
    #[allow(dead_code)]
    ever_referenced: i64,
}

#[derive(Debug, Deserialize)]
struct FileIdRow {
    file_id: String,
}

#[durable_object]
pub struct SyncCoordinator {
    pub(super) state: State,
    pub(super) env: Env,
    /// Cached vault_id for this DO instance; the kv row remains the durable
    /// copy for alarm wakeups after eviction.
    vault_id: RefCell<Option<String>>,
}

impl SyncCoordinator {
    fn cached_vault_id(&self, sql: &SqlStorage) -> String {
        if let Some(id) = self.vault_id.borrow().as_ref() {
            return id.clone();
        }
        let id = kv_get(sql, "vault_id").ok().flatten().unwrap_or_default();
        if !id.is_empty() {
            *self.vault_id.borrow_mut() = Some(id.clone());
        }
        id
    }
}

impl DurableObject for SyncCoordinator {
    fn new(state: State, env: Env) -> Self {
        let storage = state.storage();
        let sql = storage.sql();
        if let Err(e) = Self::init_schema(&sql) {
            console_error!("failed to initialize SyncCoordinator schema: {e}");
        }
        if state.get_websocket_auto_response().is_none() {
            match WebSocketRequestResponsePair::new(HEARTBEAT_REQUEST, HEARTBEAT_RESPONSE) {
                Ok(pair) => state.set_websocket_auto_response(&pair),
                Err(e) => console_error!("failed to set websocket auto response: {:?}", e),
            }
        }
        Self {
            state,
            env,
            vault_id: RefCell::new(None),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match self.dispatch_do(req).await {
            Ok(resp) => Ok(resp),
            Err(err) => Ok(err.to_response()),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        self.run_alarm().await
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let text = match message {
            WebSocketIncomingMessage::String(s) => s,
            WebSocketIncomingMessage::Binary(b) => String::from_utf8_lossy(&b).to_string(),
        };
        if text == HEARTBEAT_REQUEST {
            let _ = ws.send_with_str(HEARTBEAT_RESPONSE);
            return Ok(());
        }
        let parsed: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                let _ = ws.send_with_str(
                    "{\"type\":\"session_error\",\"code\":\"bad_request\",\"message\":\"invalid json\"}",
                );
                let _ = ws.close(Some(1008), Some("invalid json"));
                return Ok(());
            }
        };
        let msg_type = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let request_id = parsed
            .get("requestId")
            .cloned()
            .unwrap_or(Value::String(String::new()));
        let request_id_json =
            serde_json::to_string(&request_id).unwrap_or_else(|_| "\"\"".to_string());
        let sql = self.state.storage().sql();
        let vault_id = self.cached_vault_id(&sql);
        let mut hello_state = ws
            .deserialize_attachment::<HelloState>()?
            .unwrap_or_default();

        if hello_state.auth_expires_at > 0
            && now_ms() > hello_state.auth_expires_at
            && msg_type != "reauthenticate"
        {
            let _ = ws.send_with_str(
                "{\"type\":\"session_error\",\"code\":\"unauthorized\",\"message\":\"socket authentication expired\"}",
            );
            let _ = ws.close(Some(4401), Some("socket authentication expired"));
            return Ok(());
        }
        if msg_type == "hello" {
            hello_state.hello = true;
            let _ = ws.serialize_attachment(&hello_state);
            let cursor = latest_cursor(&sql);
            let ack = format!(
                "{{\"type\":\"hello_ack\",\"requestId\":{},\"cursor\":{},\"reauthenticateAfterMs\":{}}}",
                request_id_json,
                cursor,
                (socket_auth_seconds(&self.env) - 60).max(0) * 1000
            );
            let _ = ws.send_with_str(ack);
            return Ok(());
        }
        if !hello_state.hello {
            let _ = ws.send_with_str(
                "{\"type\":\"session_error\",\"code\":\"bad_request\",\"message\":\"hello required first\"}",
            );
            let _ = ws.close(Some(1008), Some("hello required first"));
            return Ok(());
        }
        match msg_type {
            "reauthenticate" => {
                let token = parsed.get("token").and_then(|v| v.as_str()).unwrap_or("");
                let secret = jwt_secret(&self.env).unwrap_or_else(|_| "\0invalid".to_string());
                let verified = verify_jwt(token, &secret, "sync").ok().filter(|c| {
                    c.vlt.as_deref() == Some(vault_id.as_str())
                        && (hello_state.session_id.is_empty() || c.sid == hello_state.session_id)
                        && (hello_state.device_id.is_empty() || c.dev == hello_state.device_id)
                });
                let tombstoned =
                    kv_get(&sql, "vault_deleted").ok().flatten().as_deref() == Some("1");
                let mut session_ok = verified.is_some() && !tombstoned;
                if session_ok {
                    if let Some(c) = &verified {
                        if let Ok(db) = self.env.d1("DB") {
                            #[derive(Deserialize)]
                            struct LiveRow {
                                revoked_at: Option<i64>,
                                expires_at: i64,
                                user_disabled_at: Option<i64>,
                            }
                            match db
                                .prepare(
                                    "SELECT s.revoked_at, s.expires_at, u.disabled_at AS user_disabled_at \
                                     FROM sessions s JOIN users u ON u.id = s.user_id \
                                     WHERE s.id = ?1",
                                )
                                .bind(&[js(&c.sid)])?
                                .first::<LiveRow>(None)
                                .await
                            {
                                Ok(Some(r))
                                    if r.revoked_at.is_none()
                                        && r.user_disabled_at.is_none()
                                        && r.expires_at > now_ms() => {}
                                _ => session_ok = false,
                            }
                        } else {
                            session_ok = false;
                        }
                    }
                }
                if session_ok {
                    if let Some(jti) = verified.as_ref().and_then(|c| c.jti.as_deref()) {
                        let key = format!("jti:{jti}");
                        if kv_get(&sql, &key).ok().flatten().is_some() {
                            session_ok = false;
                        } else if let Some(exp) = verified.as_ref().map(|c| c.exp) {
                            let _ = kv_set(&sql, &key, &exp.to_string());
                        }
                    }
                }
                if session_ok {
                    hello_state.auth_expires_at = now_ms() + socket_auth_seconds(&self.env) * 1000;
                    let _ = ws.serialize_attachment(&hello_state);
                    let ack = format!(
                        "{{\"type\":\"reauthenticated\",\"requestId\":{},\"reauthenticateAfterMs\":{}}}",
                        request_id_json,
                        (socket_auth_seconds(&self.env) - 60).max(0) * 1000
                    );
                    let _ = ws.send_with_str(ack);
                } else {
                    let _ = ws.send_with_str(
                        "{\"type\":\"session_error\",\"code\":\"unauthorized\",\"message\":\"token expired\"}",
                    );
                    let _ = ws.close(Some(4401), Some("token expired"));
                }
            }
            other => {
                let msg = json!({
                    "type": "session_error",
                    "code": "bad_request",
                    "message": format!("unknown message type: {}", other),
                })
                .to_string();
                let _ = ws.send_with_str(msg);
            }
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        _ws: WebSocket,
        _code: usize,
        _reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        Ok(())
    }

    async fn websocket_error(&self, _ws: WebSocket, _error: Error) -> Result<()> {
        Ok(())
    }
}

/// The gateway stamps the authenticated session's device into this header;
/// commit/restore bodies must claim the same device (no spoofed attribution
/// or broadcast exclusion).
fn check_session_device(req: &Request, claimed: &str) -> ApiResult<()> {
    // Fail closed: the gateway stamps this header from the authenticated
    // session on every forwarded request; a missing stamp means the request
    // did not come through the gateway and must not be trusted.
    match req.headers().get("X-Session-Device-Id").ok().flatten() {
        Some(session_device) if session_device == claimed => Ok(()),
        _ => Err(ApiError::forbidden(
            "device_id does not match the authenticated session",
        )),
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HelloState {
    hello: bool,
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    device_id: String,
    /// Connection authentication deadline (ms); reauthenticate extends it.
    #[serde(default)]
    auth_expires_at: i64,
}

impl SyncCoordinator {
    async fn dispatch_do(&self, req: Request) -> ApiResult<Response> {
        let path = req.path();
        let (vault_id, tail) =
            Self::parse_vault_path(&path).ok_or_else(|| ApiError::not_found("route not found"))?;
        {
            let sql = self.state.storage().sql();
            match kv_get(&sql, "vault_id").ok().flatten() {
                // A DO is bound to exactly one vault for life; never rebind.
                // A mismatched path means a routing bug or a forged internal
                // request, and rebinding would cross-contaminate vaults.
                Some(bound) if bound != vault_id => {
                    return Err(ApiError::not_found("route not found"));
                }
                Some(_) => {}
                None => {
                    let _ = kv_set(&sql, "vault_id", &vault_id);
                }
            }
            *self.vault_id.borrow_mut() = Some(vault_id.clone());
            // Deleted vaults stay tombstoned: in-flight requests that were
            // authenticated before deletion must not resurrect data.
            let tombstoned = kv_get(&sql, "vault_deleted").ok().flatten().as_deref() == Some("1");
            if tombstoned && tail.first().map(|s| s.as_str()) != Some("_internal") {
                return Err(ApiError::new(
                    410,
                    "vault_deleted",
                    "vault has been deleted",
                ));
            }
        }
        let method = req.method().clone();
        let tail_refs: Vec<&str> = tail.iter().map(|s| s.as_str()).collect();

        if method == Method::Get && tail_refs == ["ws"] {
            return self.handle_websocket(req, &vault_id).await;
        }
        match (method, tail_refs.as_slice()) {
            (Method::Post, ["_internal", "vault-delete"]) => {
                self.handle_vault_delete(&vault_id).await
            }
            (Method::Post, ["_internal", "close-session"]) => self.handle_close_session(req).await,
            (Method::Post, ["_internal", "close-sessions"]) => {
                self.handle_close_sessions(req).await
            }
            (Method::Post, ["blobs", "missing"]) => self.handle_missing(req).await,
            (Method::Post, ["blobs", hash, "prepare-upload"]) => {
                let hash = hash.to_string();
                self.handle_blob_prepare_upload(&hash).await
            }
            (Method::Post, ["blobs", hash, "register"]) => {
                let hash = hash.to_string();
                self.handle_blob_register(&hash, req).await
            }
            (Method::Post, ["blobs", hash, "lease"]) => {
                let hash = hash.to_string();
                self.handle_lease(&hash, req).await
            }
            (Method::Post, ["commits"]) => self.handle_commit(req, &vault_id).await,
            (Method::Get, ["changes"]) => {
                let vault_clone = vault_id.clone();
                self.handle_changes(&req, &vault_clone).await
            }
            (Method::Get, ["snapshot"]) => self.handle_snapshot(&req).await,
            (Method::Get, ["files", file_id, "versions"]) => {
                let f = file_id.to_string();
                self.handle_versions(&req, &f).await
            }
            (Method::Get, ["deleted"]) => self.handle_deleted(&req).await,
            (Method::Post, ["files", file_id, "restore"]) => {
                let f = file_id.to_string();
                self.handle_restore(req, &f).await
            }
            (Method::Post, ["history", "purge"]) => {
                let vault_clone = vault_id.clone();
                self.handle_purge(req, &vault_clone).await
            }
            (Method::Get, ["history", "purge-status"]) => self.handle_purge_status().await,
            _ => Err(ApiError::not_found("route not found")),
        }
    }
}
