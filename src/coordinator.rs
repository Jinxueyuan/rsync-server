use crate::auth::{jwt_secret, verify_jwt};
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

const HEARTBEAT_REQUEST: &str = "{\"type\":\"heartbeat\",\"requestId\":\"heartbeat\"}";
const HEARTBEAT_RESPONSE: &str = "{\"type\":\"heartbeat_ack\",\"requestId\":\"heartbeat\"}";
const REAUTH_AFTER_MS: i64 = 840_000;
const DEFAULT_CHUNK_LIMIT: usize = 2_097_193;
const COALESCE_WINDOW_MS: i64 = 300_000;
const ORPHAN_GRACE_MS: i64 = 120_000;
const GC_BATCH_LIMIT: i64 = 100;
/// A GC claim older than this is assumed abandoned (DO evicted mid-delete)
/// and may be re-claimed by a later alarm.
const GC_CLAIM_STALE_MS: i64 = 600_000;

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
    deleting_at: Option<i64>,
    #[allow(dead_code)]
    created_at: i64,
}

#[derive(Debug, Deserialize)]
struct FileIdRow {
    file_id: String,
}

#[derive(Debug, Deserialize)]
struct RevokedRow {
    revoked_at: Option<i64>,
}

fn recompute_stats(sql: &SqlStorage, now: i64, mark_dirty: bool) -> Result<()> {
    sql_exec(
        sql,
        "INSERT OR IGNORE INTO vault_meta (id, used_bytes, current_bytes, history_bytes, \
         reclaiming_bytes, file_count, version_count, stats_dirty, last_synced_at) \
         VALUES (1, 0, 0, 0, 0, 0, 0, 0, NULL)",
        vec![],
    )?;
    let used_bytes = scalar_i64(
        sql,
        "SELECT COALESCE(SUM(size_bytes), 0) AS v FROM blobs",
        vec![],
    )?;
    let reclaiming_bytes = scalar_i64(
        sql,
        "SELECT COALESCE(SUM(CASE WHEN ref_count = 0 AND orphaned_at IS NOT NULL THEN size_bytes ELSE 0 END), 0) AS v FROM blobs",
        vec![],
    )?;
    let current_bytes = scalar_i64(
        sql,
        "SELECT COALESCE(SUM(size_bytes), 0) AS v FROM blobs WHERE hash IN (\
         SELECT DISTINCT je.value FROM files f \
         JOIN file_versions v ON v.version_id = f.current_version_id, \
         json_each(v.chunks_json) je WHERE f.deleted_at IS NULL)",
        vec![],
    )?;
    let history_bytes = (used_bytes - current_bytes - reclaiming_bytes).max(0);
    let file_count = scalar_i64(
        sql,
        "SELECT COUNT(*) AS v FROM files WHERE deleted_at IS NULL",
        vec![],
    )?;
    let version_count = scalar_i64(sql, "SELECT COUNT(*) AS v FROM file_versions", vec![])?;

    sql_exec(
        sql,
        "UPDATE vault_meta SET used_bytes = ?, current_bytes = ?, history_bytes = ?, \
         reclaiming_bytes = ?, file_count = ?, version_count = ?, \
         stats_dirty = CASE WHEN ? THEN 1 ELSE stats_dirty END, \
         last_synced_at = ? WHERE id = 1",
        vec![
            sv_i(used_bytes),
            sv_i(current_bytes),
            sv_i(history_bytes),
            sv_i(reclaiming_bytes),
            sv_i(file_count),
            sv_i(version_count),
            sv_i(if mark_dirty { 1 } else { 0 }),
            sv_i(now),
        ],
    )?;
    Ok(())
}

/// Mark stats stale without recomputing them. The full recompute runs once
/// in alarm() right before the D1 flush, so a burst of N commits/registers
/// costs one scan instead of N.
fn mark_stats_dirty(sql: &SqlStorage, now: i64) -> Result<()> {
    sql_exec(
        sql,
        "INSERT OR IGNORE INTO vault_meta (id, used_bytes, current_bytes, history_bytes, \
         reclaiming_bytes, file_count, version_count, stats_dirty, last_synced_at) \
         VALUES (1, 0, 0, 0, 0, 0, 0, 0, NULL)",
        vec![],
    )?;
    sql_exec(
        sql,
        "UPDATE vault_meta SET stats_dirty = 1, last_synced_at = ? WHERE id = 1",
        vec![sv_i(now)],
    )?;
    Ok(())
}

fn schedule_stats_flush(sql: &SqlStorage, now: i64) -> i64 {
    // 5s debounce, but never starve the flush for more than 30s under
    // continuous writes (quota checks read the flushed stats).
    let first_dirty = kv_get(sql, "stats_first_dirty")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&t| t <= now && now - t < 3_600_000);
    let first = match first_dirty {
        Some(t) => t,
        None => {
            let _ = kv_set(sql, "stats_first_dirty", &now.to_string());
            now
        }
    };
    let due = (now + 5000).min(first + 30_000).max(now);
    let _ = kv_set(sql, "stats_due", &due.to_string());
    due
}

async fn ensure_alarm_at(state: &State, target_ms: i64) {
    let storage = state.storage();
    match storage.get_alarm().await {
        Ok(Some(current)) if current <= target_ms => {}
        _ => {
            // workers-rs interprets i64/Duration as an offset from now; convert absolute ms to offset.
            let delay = (target_ms - now_ms()).max(0) as u64;
            let _ = storage
                .set_alarm(std::time::Duration::from_millis(delay))
                .await;
        }
    }
}

async fn flush_stats_to_d1(env: &Env, vault_id: &str, sql: &SqlStorage) -> Result<()> {
    #[derive(Deserialize)]
    struct MetaRow {
        used_bytes: i64,
        current_bytes: i64,
        history_bytes: i64,
        reclaiming_bytes: i64,
        file_count: i64,
        version_count: i64,
        last_synced_at: Option<i64>,
    }
    let meta = sql_one::<MetaRow>(
        sql,
        "SELECT used_bytes, current_bytes, history_bytes, reclaiming_bytes, file_count, \
         version_count, last_synced_at FROM vault_meta WHERE id = 1",
        vec![],
    )?;
    let Some(meta) = meta else {
        return Ok(());
    };
    let db = env.d1("DB")?;
    db.prepare(
        "UPDATE vaults SET used_bytes = ?1, current_bytes = ?2, history_bytes = ?3, \
         reclaiming_bytes = ?4, file_count = ?5, version_count = ?6, \
         last_synced_at = COALESCE(?7, last_synced_at) \
         WHERE id = ?8 AND deleted_at IS NULL",
    )
    .bind(&[
        ji(meta.used_bytes),
        ji(meta.current_bytes),
        ji(meta.history_bytes),
        ji(meta.reclaiming_bytes),
        ji(meta.file_count),
        ji(meta.version_count),
        match meta.last_synced_at {
            Some(v) => ji(v),
            None => JsValue::NULL,
        },
        js(vault_id),
    ])?
    .run()
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

#[durable_object]
pub struct SyncCoordinator {
    state: State,
    env: Env,
}

impl SyncCoordinator {
    fn init_schema(sql: &SqlStorage) -> Result<()> {
        let statements = [
            "CREATE TABLE IF NOT EXISTS files (\
                file_id TEXT PRIMARY KEY,\
                encrypted_path TEXT NOT NULL,\
                path_hash TEXT NOT NULL,\
                encrypted_meta TEXT NOT NULL,\
                current_version_id TEXT NOT NULL,\
                revision INTEGER NOT NULL,\
                ciphertext_bytes INTEGER NOT NULL,\
                deleted_at INTEGER,\
                updated_at INTEGER NOT NULL)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_files_active_path ON files(path_hash) WHERE deleted_at IS NULL",
            "CREATE TABLE IF NOT EXISTS file_versions (\
                version_id TEXT PRIMARY KEY,\
                file_id TEXT NOT NULL,\
                revision INTEGER NOT NULL,\
                encrypted_path TEXT NOT NULL,\
                path_hash TEXT NOT NULL,\
                encrypted_meta TEXT NOT NULL,\
                ciphertext_bytes INTEGER NOT NULL,\
                chunks_json TEXT NOT NULL,\
                device_id TEXT NOT NULL,\
                is_deleted INTEGER NOT NULL DEFAULT 0,\
                created_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS idx_versions_file ON file_versions(file_id, revision DESC)",
            "CREATE INDEX IF NOT EXISTS idx_versions_created ON file_versions(created_at)",
            "CREATE TABLE IF NOT EXISTS blobs (\
                hash TEXT PRIMARY KEY,\
                size_bytes INTEGER NOT NULL,\
                ref_count INTEGER NOT NULL,\
                orphaned_at INTEGER,\
                deleting_at INTEGER,\
                created_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS idx_blobs_orphaned ON blobs(orphaned_at) WHERE ref_count = 0",
            "CREATE TABLE IF NOT EXISTS changelog (\
                cursor INTEGER PRIMARY KEY AUTOINCREMENT,\
                file_id TEXT NOT NULL,\
                version_id TEXT NOT NULL,\
                op TEXT NOT NULL CHECK (op IN ('upsert', 'delete', 'restore')),\
                revision INTEGER,\
                encrypted_path TEXT,\
                path_hash TEXT,\
                encrypted_meta TEXT,\
                ciphertext_bytes INTEGER,\
                chunks_json TEXT,\
                created_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS download_leases (\
                hash TEXT NOT NULL,\
                expires_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS idx_leases_hash ON download_leases(hash)",
            "CREATE INDEX IF NOT EXISTS idx_leases_hash_expires ON download_leases(hash, expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_leases_expires ON download_leases(expires_at)",
            "CREATE INDEX IF NOT EXISTS idx_files_deleted ON files(deleted_at DESC) WHERE deleted_at IS NOT NULL",
            "CREATE TABLE IF NOT EXISTS vault_meta (\
                id INTEGER PRIMARY KEY CHECK (id = 1),\
                used_bytes INTEGER NOT NULL DEFAULT 0,\
                current_bytes INTEGER NOT NULL DEFAULT 0,\
                history_bytes INTEGER NOT NULL DEFAULT 0,\
                reclaiming_bytes INTEGER NOT NULL DEFAULT 0,\
                file_count INTEGER NOT NULL DEFAULT 0,\
                version_count INTEGER NOT NULL DEFAULT 0,\
                stats_dirty INTEGER NOT NULL DEFAULT 0,\
                last_synced_at INTEGER)",
            "CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
        ];
        for stmt in statements {
            sql_exec(sql, stmt, vec![])?;
        }
        // Migrations for DO databases created before these columns existed.
        // changelog carries a snapshot of the version it points at so that
        // purging/coalescing the version row cannot erase the change (in
        // particular a delete tombstone) from offline devices' feeds.
        #[derive(Deserialize)]
        struct Col {
            name: String,
        }
        for (table, columns) in [
            ("blobs", vec![("deleting_at", "INTEGER")]),
            (
                "changelog",
                vec![
                    ("revision", "INTEGER"),
                    ("encrypted_path", "TEXT"),
                    ("path_hash", "TEXT"),
                    ("encrypted_meta", "TEXT"),
                    ("ciphertext_bytes", "INTEGER"),
                    ("chunks_json", "TEXT"),
                ],
            ),
        ] {
            let existing: Vec<Col> =
                sql_query(sql, &format!("PRAGMA table_info({table})"), vec![])?;
            let names: HashSet<&str> = existing.iter().map(|c| c.name.as_str()).collect();
            for (name, ty) in columns {
                if !names.contains(name) {
                    sql_exec(
                        sql,
                        &format!("ALTER TABLE {table} ADD COLUMN {name} {ty}"),
                        vec![],
                    )?;
                }
            }
        }
        Ok(())
    }

    async fn broadcast_cursor(&self, cursor: i64, exclude_device: Option<&str>) {
        let msg = format!("{{\"type\":\"cursor_advanced\",\"cursor\":{}}}", cursor);
        let exclude_tag = exclude_device.map(|d| format!("dev:{}", d));
        for ws in self.state.get_websockets() {
            if let Some(tag) = &exclude_tag {
                let tags = self.state.get_tags(&ws);
                if tags.iter().any(|t| t == tag) {
                    continue;
                }
            }
            let _ = ws.send_with_str(&msg);
        }
    }

    fn parse_vault_path(path: &str) -> Option<(String, Vec<String>)> {
        let segments: Vec<&str> = path
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        // /api/v1/vaults/{vaultId}/...
        if segments.len() >= 5
            && segments[0] == "api"
            && segments[1] == "v1"
            && segments[2] == "vaults"
        {
            let vault_id = segments[3].to_string();
            let tail: Vec<String> = segments[4..].iter().map(|s| s.to_string()).collect();
            Some((vault_id, tail))
        } else {
            None
        }
    }

    async fn handle_websocket(&self, req: Request, vault_id: &str) -> ApiResult<Response> {
        let upgrade = req
            .headers()
            .get("Upgrade")
            .ok()
            .flatten()
            .unwrap_or_default()
            .to_lowercase();
        if upgrade != "websocket" {
            return Err(ApiError::bad_request("expected websocket upgrade"));
        }
        let protocols_raw = req
            .headers()
            .get("Sec-WebSocket-Protocol")
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut token: Option<String> = None;
        for part in protocols_raw.split(',') {
            let p = part.trim();
            if let Some(t) = p.strip_prefix("sync.auth.") {
                token = Some(t.to_string());
            }
        }
        let token = token.ok_or_else(|| ApiError::unauthorized("missing sync.auth subprotocol"))?;
        let secret = jwt_secret(&self.env)?;
        let claims = verify_jwt(&token, &secret, "sync")
            .map_err(|e| ApiError::unauthorized(e.to_string()))?;
        if claims.vlt.as_deref() != Some(vault_id) {
            return Err(ApiError::forbidden("sync token vault mismatch"));
        }
        // Ensure the underlying session has not been revoked.
        if let Ok(db) = self.env.d1("DB") {
            let row = db
                .prepare("SELECT revoked_at FROM sessions WHERE id = ?1")
                .bind(&[js(&claims.sid)])
                .map_err(|e| ApiError::internal(e.to_string()))?
                .first::<RevokedRow>(None)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            match row {
                Some(r) if r.revoked_at.is_none() => {}
                _ => return Err(ApiError::session_revoked("session revoked")),
            }
        }

        let pair = WebSocketPair::new().map_err(|e| ApiError::internal(e.to_string()))?;
        let tag = format!("dev:{}", claims.dev);
        self.state.accept_websocket_with_tags(&pair.server, &[&tag]);
        let _ = pair
            .server
            .serialize_attachment(HelloState { hello: false });
        let mut resp =
            Response::from_websocket(pair.client).map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = resp.headers_mut().set("Sec-WebSocket-Protocol", "sync.v1");
        Ok(resp)
    }

    async fn handle_commit(&self, mut req: Request, vault_id: &str) -> ApiResult<Response> {
        // 50 mutations x up to 65536 chunk hashes needs a larger cap.
        let body: CommitRequest = parse_json_body_limited(&mut req, 16 * 1024 * 1024).await?;
        if !validate_id(&body.device_id, "dev") {
            return Err(ApiError::bad_request("device_id must be dev_<ULID>"));
        }
        if body.mutations.is_empty() || body.mutations.len() > 50 {
            return Err(ApiError::bad_request(
                "mutations must contain between 1 and 50 items",
            ));
        }
        let now = now_ms();
        let storage = self.state.storage();
        let sql = storage.sql();
        let err_cell: Rc<RefCell<Option<ApiError>>> = Rc::new(RefCell::new(None));
        let results_cell: Rc<RefCell<Vec<CommitResultItem>>> = Rc::new(RefCell::new(Vec::new()));
        let cursor_cell = Rc::new(Cell::new(0i64));
        let ec = err_cell.clone();
        let rc = results_cell.clone();
        let cc = cursor_cell.clone();
        let sql_tx = sql.clone();
        let device_id = body.device_id.clone();
        let device_for_broadcast = device_id.clone();
        let tx_res = storage.transaction_sync(move || {
            match commit_tx(
                &sql_tx,
                &body,
                &device_id,
                now,
                &mut rc.borrow_mut(),
                cc.clone(),
            ) {
                Ok(()) => Ok(()),
                Err(e) => {
                    *ec.borrow_mut() = Some(e);
                    Err(Error::RustError("commit rolled back".into()))
                }
            }
        });
        if let Some(err) = err_cell.borrow().clone() {
            return Err(err);
        }
        tx_res.map_err(|e| ApiError::internal(format!("commit transaction failed: {e}")))?;
        let cursor = cursor_cell.get();
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        self.broadcast_cursor(cursor, Some(&device_for_broadcast))
            .await;
        let _ = vault_id;
        let payload = CommitResponse {
            cursor,
            results: (*results_cell.borrow()).clone(),
        };
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_changes(&self, req: &Request, vault_id: &str) -> ApiResult<Response> {
        let params = parse_query(req);
        let after_cursor = match params.get("after_cursor") {
            Some(v) => v
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("after_cursor must be an integer"))?,
            None => 0,
        };
        if after_cursor < 0 {
            return Err(ApiError::bad_request("after_cursor must be >= 0"));
        }
        let limit = match params.get("limit") {
            Some(v) => v
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("limit must be an integer"))?,
            None => 100,
        };
        if !(1..=200).contains(&limit) {
            return Err(ApiError::bad_request("limit must be between 1 and 200"));
        }
        let sql = self.state.storage().sql();
        let latest = latest_cursor(&sql);
        #[derive(Deserialize)]
        struct ChangeRow {
            cursor: i64,
            op: String,
            file_id: String,
            version_id: String,
            revision: i64,
            encrypted_path: String,
            path_hash: String,
            encrypted_meta: String,
            ciphertext_bytes: i64,
            chunks_json: String,
            deleted_at: Option<i64>,
            updated_at: i64,
        }
        let rows = sql_query::<ChangeRow>(
            &sql,
            "SELECT c.cursor AS cursor, c.op AS op, c.file_id AS file_id, c.version_id AS version_id, \
             COALESCE(c.revision, v.revision, 0) AS revision, \
             COALESCE(c.encrypted_path, v.encrypted_path, '') AS encrypted_path, \
             COALESCE(c.path_hash, v.path_hash, '') AS path_hash, \
             COALESCE(c.encrypted_meta, v.encrypted_meta, '') AS encrypted_meta, \
             COALESCE(c.ciphertext_bytes, v.ciphertext_bytes, 0) AS ciphertext_bytes, \
             COALESCE(c.chunks_json, v.chunks_json, '[]') AS chunks_json, \
             CASE WHEN c.op = 'delete' OR v.is_deleted = 1 THEN c.created_at ELSE NULL END AS deleted_at, \
             c.created_at AS updated_at \
             FROM changelog c LEFT JOIN file_versions v ON v.version_id = c.version_id \
             WHERE c.cursor > ? ORDER BY c.cursor ASC LIMIT ?",
            vec![sv_i(after_cursor), sv_i(limit + 1)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        let has_more = rows.len() as i64 > limit;
        let changes: Vec<ChangeItem> = rows
            .into_iter()
            .take(limit as usize)
            .map(|r| ChangeItem {
                cursor: r.cursor,
                op: r.op,
                file_id: r.file_id,
                version_id: r.version_id,
                revision: r.revision,
                encrypted_path: r.encrypted_path,
                path_hash: r.path_hash,
                encrypted_meta: r.encrypted_meta,
                ciphertext_bytes: r.ciphertext_bytes,
                chunks: parse_chunks(&r.chunks_json),
                deleted_at: r.deleted_at,
                updated_at: r.updated_at,
            })
            .collect();
        let payload = ChangesResponse {
            latest_cursor: latest.max(after_cursor),
            has_more,
            changes,
        };
        let _ = vault_id;
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_versions(&self, req: &Request, file_id: &str) -> ApiResult<Response> {
        if !validate_id(file_id, "fil") {
            return Err(ApiError::bad_request("invalid file_id"));
        }
        let params = parse_query(req);
        let before_revision = match params.get("before_revision") {
            Some(v) => Some(
                v.parse::<i64>()
                    .map_err(|_| ApiError::bad_request("before_revision must be an integer"))?,
            ),
            None => None,
        };
        let limit = match params.get("limit") {
            Some(v) => v
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("limit must be an integer"))?,
            None => 20,
        };
        if !(1..=100).contains(&limit) {
            return Err(ApiError::bad_request("limit must be between 1 and 100"));
        }
        let sql = self.state.storage().sql();
        let file = sql_one::<FileRow>(
            &sql,
            "SELECT file_id, encrypted_path, path_hash, encrypted_meta, current_version_id, \
             revision, ciphertext_bytes, deleted_at, updated_at FROM files WHERE file_id = ?",
            vec![sv_s(file_id)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        let Some(file) = file else {
            return Err(ApiError::not_found("file not found"));
        };
        let rows = if let Some(before) = before_revision {
            sql_query::<VersionRow>(
                &sql,
                "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                 ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                 FROM file_versions WHERE file_id = ? AND revision < ? \
                 ORDER BY revision DESC LIMIT ?",
                vec![sv_s(file_id), sv_i(before), sv_i(limit + 1)],
            )
        } else {
            sql_query::<VersionRow>(
                &sql,
                "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                 ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                 FROM file_versions WHERE file_id = ? ORDER BY revision DESC LIMIT ?",
                vec![sv_s(file_id), sv_i(limit + 1)],
            )
        }
        .map_err(|e| ApiError::internal(e.to_string()))?;
        let has_more = rows.len() as i64 > limit;
        let versions: Vec<VersionItem> = rows
            .into_iter()
            .take(limit as usize)
            .map(|v| VersionItem {
                is_current: v.version_id == file.current_version_id,
                is_deleted: v.is_deleted != 0,
                version_id: v.version_id,
                revision: v.revision,
                encrypted_path: v.encrypted_path,
                encrypted_meta: v.encrypted_meta,
                ciphertext_bytes: v.ciphertext_bytes,
                device_id: v.device_id,
                created_at: v.created_at,
            })
            .collect();
        let payload = VersionsResponse {
            file_id: file.file_id,
            current_version_id: file.current_version_id,
            has_more,
            versions,
        };
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_deleted(&self, req: &Request) -> ApiResult<Response> {
        let params = parse_query(req);
        let before_deleted_at = match params.get("before_deleted_at") {
            Some(v) => Some(
                v.parse::<i64>()
                    .map_err(|_| ApiError::bad_request("before_deleted_at must be an integer"))?,
            ),
            None => None,
        };
        let limit = match params.get("limit") {
            Some(v) => v
                .parse::<i64>()
                .map_err(|_| ApiError::bad_request("limit must be an integer"))?,
            None => 50,
        };
        if !(1..=100).contains(&limit) {
            return Err(ApiError::bad_request("limit must be between 1 and 100"));
        }
        let sql = self.state.storage().sql();
        // One query: last content version per deleted file via a correlated
        // subquery on the (file_id, revision) index, instead of N+1 lookups.
        #[derive(Deserialize)]
        struct DeletedRow {
            file_id: String,
            revision: i64,
            deleted_at: Option<i64>,
            last_version_id: Option<String>,
            last_encrypted_path: Option<String>,
            last_encrypted_meta: Option<String>,
            last_ciphertext_bytes: Option<i64>,
            current_version_id: String,
            encrypted_path: String,
            encrypted_meta: String,
            ciphertext_bytes: i64,
        }
        let base =
            "SELECT f.file_id AS file_id, f.revision AS revision, f.deleted_at AS deleted_at, \
             f.current_version_id AS current_version_id, f.encrypted_path AS encrypted_path, \
             f.encrypted_meta AS encrypted_meta, f.ciphertext_bytes AS ciphertext_bytes, \
             v.version_id AS last_version_id, v.encrypted_path AS last_encrypted_path, \
             v.encrypted_meta AS last_encrypted_meta, v.ciphertext_bytes AS last_ciphertext_bytes \
             FROM files f LEFT JOIN file_versions v ON v.version_id = (\
               SELECT version_id FROM file_versions \
               WHERE file_id = f.file_id AND is_deleted = 0 ORDER BY revision DESC LIMIT 1) \
             WHERE f.deleted_at IS NOT NULL";
        let rows = if let Some(before) = before_deleted_at {
            sql_query::<DeletedRow>(
                &sql,
                &format!("{base} AND f.deleted_at < ? ORDER BY f.deleted_at DESC LIMIT ?"),
                vec![sv_i(before), sv_i(limit + 1)],
            )
        } else {
            sql_query::<DeletedRow>(
                &sql,
                &format!("{base} ORDER BY f.deleted_at DESC LIMIT ?"),
                vec![sv_i(limit + 1)],
            )
        }
        .map_err(|e| ApiError::internal(e.to_string()))?;
        let has_more = rows.len() as i64 > limit;
        let items = rows
            .into_iter()
            .take(limit as usize)
            .map(|r| DeletedItem {
                file_id: r.file_id,
                last_content_version_id: r.last_version_id.unwrap_or(r.current_version_id),
                current_revision: r.revision,
                encrypted_path: r.last_encrypted_path.unwrap_or(r.encrypted_path),
                encrypted_meta: r.last_encrypted_meta.unwrap_or(r.encrypted_meta),
                ciphertext_bytes: r.last_ciphertext_bytes.unwrap_or(r.ciphertext_bytes),
                deleted_at: r.deleted_at.unwrap_or(0),
            })
            .collect();
        let payload = DeletedResponse { has_more, items };
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_restore(&self, mut req: Request, file_id: &str) -> ApiResult<Response> {
        if !validate_id(file_id, "fil") {
            return Err(ApiError::bad_request("invalid file_id"));
        }
        let body: RestoreRequest = parse_json_body(&mut req).await?;
        if !validate_id(&body.target_version_id, "ver") {
            return Err(ApiError::bad_request("invalid target_version_id"));
        }
        if !validate_id(&body.device_id, "dev") {
            return Err(ApiError::bad_request("invalid device_id"));
        }
        match (&body.override_encrypted_path, &body.override_path_hash) {
            (Some(p), Some(h)) => {
                validate_b64u_field(p, "override_encrypted_path")?;
                if !is_sha256_hex(h) {
                    return Err(ApiError::bad_request(
                        "override_path_hash must be sha256 hex",
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(ApiError::bad_request(
                    "override_encrypted_path and override_path_hash must be provided together",
                ))
            }
        }
        let now = now_ms();
        let storage = self.state.storage();
        let sql = storage.sql();
        let err_cell: Rc<RefCell<Option<ApiError>>> = Rc::new(RefCell::new(None));
        let resp_cell: Rc<RefCell<Option<RestoreResponse>>> = Rc::new(RefCell::new(None));
        let ec = err_cell.clone();
        let rc = resp_cell.clone();
        let sql_tx = sql.clone();
        let file_id_owned = file_id.to_string();
        let device_for_broadcast = body.device_id.clone();
        let tx_res = storage.transaction_sync(move || {
            match restore_tx(&sql_tx, &file_id_owned, &body, now) {
                Ok(resp) => {
                    *rc.borrow_mut() = Some(resp);
                    Ok(())
                }
                Err(e) => {
                    *ec.borrow_mut() = Some(e);
                    Err(Error::RustError("restore rolled back".into()))
                }
            }
        });
        if let Some(err) = err_cell.borrow().clone() {
            return Err(err);
        }
        tx_res.map_err(|e| ApiError::internal(format!("restore transaction failed: {e}")))?;
        let resp = resp_cell
            .borrow_mut()
            .take()
            .ok_or_else(|| ApiError::internal("restore produced no result"))?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        self.broadcast_cursor(resp.cursor, Some(&device_for_broadcast))
            .await;
        Ok(json_response(
            &serde_json::to_value(&resp).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_purge(&self, mut req: Request, vault_id: &str) -> ApiResult<Response> {
        let body: PurgeRequest = parse_json_body(&mut req).await?;
        validate_purge_request(&body)?;
        let now = now_ms();
        let storage = self.state.storage();
        let sql = storage.sql();
        let selected = select_purge_versions(&sql, &body, now)
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let (versions, deleted_file_ids) = selected;
        let reclaimable =
            compute_reclaimable(&sql, &versions).map_err(|e| ApiError::internal(e.to_string()))?;
        let deleted_versions = versions.len() as i64;
        if body.dry_run {
            let payload = PurgeResponse {
                dry_run: true,
                deleted_versions,
                reclaimable_bytes: reclaimable,
                status: "dry_run".to_string(),
            };
            return Ok(json_response(
                &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
                200,
            ));
        }
        let err_cell: Rc<RefCell<Option<ApiError>>> = Rc::new(RefCell::new(None));
        let ec = err_cell.clone();
        let sql_tx = sql.clone();
        let versions_tx = versions.clone();
        let deleted_files_tx = deleted_file_ids.clone();
        let tx_res = storage.transaction_sync(move || {
            match purge_apply(&sql_tx, &versions_tx, &deleted_files_tx, now) {
                Ok(()) => Ok(()),
                Err(e) => {
                    *ec.borrow_mut() = Some(ApiError::internal(e.to_string()));
                    Err(Error::RustError("purge rolled back".into()))
                }
            }
        });
        if let Some(err) = err_cell.borrow().clone() {
            return Err(err);
        }
        tx_res.map_err(|e| ApiError::internal(format!("purge transaction failed: {e}")))?;
        let _ = schedule_stats_flush(&sql, now);
        let _ = kv_set(&sql, "gc_due", &(now + 1000).to_string());
        ensure_alarm_at(&self.state, now + 1000).await;
        let _ = vault_id;
        let payload = PurgeResponse {
            dry_run: false,
            deleted_versions,
            reclaimable_bytes: reclaimable,
            status: "gc_scheduled".to_string(),
        };
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            202,
        ))
    }

    async fn handle_purge_status(&self) -> ApiResult<Response> {
        let sql = self.state.storage().sql();
        #[derive(Deserialize)]
        struct Row {
            pending: i64,
            bytes: i64,
        }
        let row = sql_one::<Row>(
            &sql,
            "SELECT COUNT(*) AS pending, COALESCE(SUM(size_bytes), 0) AS bytes \
             FROM blobs WHERE ref_count = 0",
            vec![],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?
        .unwrap_or(Row {
            pending: 0,
            bytes: 0,
        });
        let payload = PurgeStatusResponse {
            pending_orphan_blobs: row.pending,
            reclaiming_bytes: row.bytes,
            status: if row.pending == 0 {
                "idle".to_string()
            } else {
                "running".to_string()
            },
        };
        Ok(json_response(
            &serde_json::to_value(&payload).map_err(|e| ApiError::internal(e.to_string()))?,
            200,
        ))
    }

    async fn handle_missing(&self, mut req: Request) -> ApiResult<Response> {
        let body: MissingBlobsRequest = parse_json_body(&mut req).await?;
        if body.hashes.is_empty() || body.hashes.len() > 200 {
            return Err(ApiError::bad_request(
                "hashes must contain between 1 and 200 items",
            ));
        }
        for h in &body.hashes {
            if !is_sha256_hex(h) {
                return Err(ApiError::bad_request("invalid sha256 hash"));
            }
        }
        let sql = self.state.storage().sql();
        let mut seen = HashSet::new();
        let unique: Vec<String> = body
            .hashes
            .into_iter()
            .filter(|h| seen.insert(h.clone()))
            .collect();
        let existing =
            existing_blob_hashes(&sql, &unique).map_err(|e| ApiError::internal(e.to_string()))?;
        let missing: Vec<String> = unique
            .into_iter()
            .filter(|h| !existing.contains(h))
            .collect();
        Ok(json_response(&json!({ "missing": missing }), 200))
    }

    async fn handle_blob_register(&self, hash: &str, mut req: Request) -> ApiResult<Response> {
        if !is_sha256_hex(hash) {
            return Err(ApiError::bad_request("invalid sha256 hash"));
        }
        let body: BlobRegisterRequest = parse_json_body(&mut req).await?;
        if body.size_bytes < 0 || body.size_bytes as usize > DEFAULT_CHUNK_LIMIT {
            return Err(ApiError::bad_request("invalid blob size_bytes"));
        }
        let now = now_ms();
        let sql = self.state.storage().sql();
        let existing = sql_one::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at FROM blobs WHERE hash = ?",
            vec![sv_s(hash)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        if let Some(blob) = existing {
            if blob.deleting_at.is_some() {
                // GC has claimed this blob; the R2 object is going away.
                // The client must retry the upload once deletion finishes.
                return Err(ApiError::conflict(
                    "blob is being garbage-collected; retry upload",
                ));
            }
            if blob.ref_count == 0 {
                // Re-upload/re-register of a pending blob restarts its
                // orphan grace period, otherwise a slow multi-chunk upload
                // could livelock against GC.
                sql_exec(
                    &sql,
                    "UPDATE blobs SET orphaned_at = ? WHERE hash = ? AND ref_count = 0 AND deleting_at IS NULL",
                    vec![sv_i(now), sv_s(hash)],
                )
                .map_err(|e| ApiError::internal(e.to_string()))?;
            }
            return Ok(json_response(
                &json!({ "hash": hash, "size_bytes": blob.size_bytes, "exists": true }),
                200,
            ));
        }
        sql_exec(
            &sql,
            "INSERT INTO blobs (hash, size_bytes, ref_count, orphaned_at, created_at) \
             VALUES (?, ?, 0, ?, ?)",
            vec![sv_s(hash), sv_i(body.size_bytes), sv_i(now), sv_i(now)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        mark_stats_dirty(&sql, now).map_err(|e| ApiError::internal(e.to_string()))?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        Ok(json_response(
            &json!({ "hash": hash, "size_bytes": body.size_bytes, "exists": false }),
            201,
        ))
    }

    async fn handle_lease(&self, hash: &str, mut req: Request) -> ApiResult<Response> {
        if !is_sha256_hex(hash) {
            return Err(ApiError::bad_request("invalid sha256 hash"));
        }
        let body: LeaseRequest = parse_json_body(&mut req).await?;
        let ttl = body.ttl_seconds.unwrap_or(180).clamp(1, 3600);
        let now = now_ms();
        let sql = self.state.storage().sql();
        let blob = sql_one::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at FROM blobs WHERE hash = ?",
            vec![sv_s(hash)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        match blob {
            None => return Err(ApiError::not_found("ciphertext blob not found")),
            Some(b) if b.deleting_at.is_some() => {
                return Err(ApiError::conflict(
                    "blob is being garbage-collected; retry download",
                ))
            }
            Some(_) => {}
        }
        sql_exec(
            &sql,
            "INSERT INTO download_leases (hash, expires_at) VALUES (?, ?)",
            vec![sv_s(hash), sv_i(now + ttl * 1000)],
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        Ok(json_response(&json!({ "ok": true }), 200))
    }

    async fn handle_vault_delete(&self, vault_id: &str) -> ApiResult<Response> {
        let now = now_ms();
        for ws in self.state.get_websockets() {
            let _ = ws.close(Some(1000), Some("vault deleted"));
        }
        let storage = self.state.storage();
        let sql = storage.sql();
        let old = now - ORPHAN_GRACE_MS;
        let done = storage.transaction_sync(|| {
            sql_exec(
                &sql,
                "UPDATE blobs SET ref_count = 0, orphaned_at = ?, deleting_at = NULL WHERE ref_count > 0 OR orphaned_at IS NULL OR deleting_at IS NOT NULL",
                vec![sv_i(old)],
            )?;
            sql_exec(&sql, "DELETE FROM files", vec![])?;
            sql_exec(&sql, "DELETE FROM file_versions", vec![])?;
            sql_exec(&sql, "DELETE FROM changelog", vec![])?;
            sql_exec(&sql, "DELETE FROM download_leases", vec![])?;
            mark_stats_dirty(&sql, now)?;
            Ok(())
        });
        done.map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, now + 1000).await;
        let _ = vault_id;
        Ok(json_response(&json!({ "status": "deleting" }), 200))
    }
}

impl SyncCoordinator {
    async fn auto_prune_if_due(
        &self,
        vault_id: &str,
        sql: &SqlStorage,
        storage: &Storage,
        now: i64,
    ) -> Result<bool> {
        let last = kv_get(sql, "last_retention_check")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if now - last < 3_600_000 {
            return Ok(false);
        }
        let db = self.env.d1("DB")?;
        #[derive(Deserialize)]
        struct PolicyRow {
            retention_days: i64,
            max_versions: i64,
        }
        let policy = db
            .prepare("SELECT retention_days, max_versions FROM vaults WHERE id = ?1 AND deleted_at IS NULL")
            .bind(&[js(vault_id)])?
            .first::<PolicyRow>(None)
            .await?;
        let Some(policy) = policy else {
            return Ok(false);
        };
        kv_set(sql, "last_retention_check", &now.to_string())?;
        let cutoff = now - policy.retention_days * 86_400_000;
        // One query for every file's prunable history: rank non-current
        // versions per file, select those too old or beyond the keep count.
        let selected: Vec<VersionRow> = sql_query(
            sql,
            "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
             ciphertext_bytes, chunks_json, device_id, is_deleted, created_at FROM (\
               SELECT v.*, ROW_NUMBER() OVER (PARTITION BY v.file_id ORDER BY v.revision DESC) AS rn \
               FROM file_versions v JOIN files f ON f.file_id = v.file_id \
               WHERE v.version_id != f.current_version_id) \
             WHERE created_at < ? OR rn > ?",
            vec![sv_i(cutoff), sv_i(policy.max_versions.max(1))],
        )?;
        if selected.is_empty() {
            return Ok(false);
        }
        let sql_tx = sql.clone();
        let selected_tx = selected.clone();
        storage.transaction_sync(move || purge_apply(&sql_tx, &selected_tx, &[], now))?;
        Ok(true)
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
        Self { state, env }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match self.dispatch_do(req).await {
            Ok(resp) => Ok(resp),
            Err(err) => Ok(err.to_response()),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let storage = self.state.storage();
        let sql = storage.sql();
        let now = now_ms();
        let vault_id = kv_get(&sql, "vault_id")?.unwrap_or_default();
        if vault_id.is_empty() {
            return Response::empty();
        }
        let mut next: Option<i64> = None;

        // 1. Flush debounced D1 stats when due.
        let dirty = scalar_i64(
            &sql,
            "SELECT stats_dirty AS v FROM vault_meta WHERE id = 1",
            vec![],
        )?;
        if dirty != 0 {
            let due = kv_get(&sql, "stats_due")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            if now >= due {
                let _ = recompute_stats(&sql, now, false);
                if let Err(e) = flush_stats_to_d1(&self.env, &vault_id, &sql).await {
                    console_error!("stats flush failed: {e}");
                    next = Some(now + 2000);
                } else {
                    // Writes that landed during the flush pushed stats_due
                    // forward; only clear dirty if nothing newer is pending.
                    let current_due = kv_get(&sql, "stats_due")?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    if current_due > due {
                        next = Some(next.map(|t| t.min(current_due)).unwrap_or(current_due));
                    } else {
                        sql_exec(
                            &sql,
                            "UPDATE vault_meta SET stats_dirty = 0 WHERE id = 1",
                            vec![],
                        )?;
                        let _ = kv_set(&sql, "stats_first_dirty", "0");
                    }
                }
            } else {
                next = Some(next.map(|t| t.min(due)).unwrap_or(due));
            }
        }

        // 2. Delete expired download leases.
        let _ = sql_exec(
            &sql,
            "DELETE FROM download_leases WHERE expires_at <= ?",
            vec![sv_i(now)],
        );

        // 3. Physical GC of orphan blobs whose grace period and leases are
        // satisfied. Claim first (synchronously, before any await): while a
        // blob is claimed, register/missing/lease/commit treat it as gone,
        // so a concurrent commit cannot acquire a blob whose R2 object is
        // about to be deleted. Stale claims (DO evicted mid-delete) can be
        // re-claimed.
        let eligible = sql_query::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at FROM blobs \
             WHERE ref_count = 0 AND orphaned_at IS NOT NULL AND orphaned_at <= ? \
             AND (deleting_at IS NULL OR deleting_at <= ?) \
             AND NOT EXISTS (SELECT 1 FROM download_leases l WHERE l.hash = blobs.hash AND l.expires_at > ?) \
             LIMIT ?",
            vec![
                sv_i(now - ORPHAN_GRACE_MS),
                sv_i(now - GC_CLAIM_STALE_MS),
                sv_i(now),
                sv_i(GC_BATCH_LIMIT),
            ],
        )?;
        let mut claimed: Vec<BlobRow> = Vec::new();
        for b in eligible {
            let updated = sql_exec(
                &sql,
                "UPDATE blobs SET deleting_at = ? WHERE hash = ? AND ref_count = 0 \
                 AND (deleting_at IS NULL OR deleting_at <= ?) \
                 AND NOT EXISTS (SELECT 1 FROM download_leases l WHERE l.hash = blobs.hash AND l.expires_at > ?)",
                vec![
                    sv_i(now),
                    sv_s(&b.hash),
                    sv_i(now - GC_CLAIM_STALE_MS),
                    sv_i(now),
                ],
        )?;
            if updated.rows_written() > 0 {
                claimed.push(b);
            }
        }
        if !claimed.is_empty() {
            let bucket = self.env.bucket("BLOBS")?;
            let keys: Vec<String> = claimed
                .iter()
                .map(|b| format!("vaults/{}/{}", vault_id, b.hash))
                .collect();
            match bucket.delete_multiple(keys).await {
                Ok(()) => {
                    for b in &claimed {
                        let _ = sql_exec(
                            &sql,
                            "DELETE FROM blobs WHERE hash = ? AND deleting_at = ? AND ref_count = 0",
                            vec![sv_s(&b.hash), sv_i(now)],
                        );
                    }
                    let _ = mark_stats_dirty(&sql, now);
                    let due = schedule_stats_flush(&sql, now);
                    next = Some(next.map(|t| t.min(due)).unwrap_or(due));
                }
                Err(e) => {
                    console_error!("R2 batch delete failed: {e}");
                    // Release our claims so a later alarm can retry.
                    for b in &claimed {
                        let _ = sql_exec(
                            &sql,
                            "UPDATE blobs SET deleting_at = NULL WHERE hash = ? AND deleting_at = ?",
                            vec![sv_s(&b.hash), sv_i(now)],
                        );
                    }
                    next = Some(next.map(|t| t.min(now + 2000)).unwrap_or(now + 2000));
                }
            }
        }
        // Wake when the next orphan actually becomes eligible (grace expiry
        // or lease expiry), not on a 2s busy poll. A full GC batch means
        // more are already eligible, so retry promptly.
        if claimed.len() as i64 >= GC_BATCH_LIMIT {
            let retry = now + 1000;
            next = Some(next.map(|t| t.min(retry)).unwrap_or(retry));
        } else {
            let earliest_orphan = scalar_i64(
                &sql,
                "SELECT COALESCE(MIN(orphaned_at), 0) AS v FROM blobs \
                 WHERE ref_count = 0 AND orphaned_at IS NOT NULL AND deleting_at IS NULL",
                vec![],
            )?;
            if earliest_orphan > 0 {
                let mut wake = earliest_orphan + ORPHAN_GRACE_MS;
                if wake <= now {
                    // Eligible by age but blocked, presumably by a lease.
                    let lease_expiry = scalar_i64(
                        &sql,
                        "SELECT COALESCE(MIN(expires_at), 0) AS v FROM download_leases WHERE expires_at > ?",
                        vec![sv_i(now)],
                    )?;
                    wake = if lease_expiry > now {
                        lease_expiry
                    } else {
                        now + 2000
                    };
                }
                next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
            }
            // Stale claims from an evicted alarm also need a wakeup.
            let earliest_claim = scalar_i64(
                &sql,
                "SELECT COALESCE(MIN(deleting_at), 0) AS v FROM blobs WHERE deleting_at IS NOT NULL",
                vec![],
            )?;
            if earliest_claim > 0 {
                let wake = (earliest_claim + GC_CLAIM_STALE_MS).max(now + 1000);
                next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
            }
        }

        // 4. Automatic retention pruning (at most once per hour).
        match self.auto_prune_if_due(&vault_id, &sql, &storage, now).await {
            Ok(true) => {
                let due = schedule_stats_flush(&sql, now);
                next = Some(next.map(|t| t.min(due)).unwrap_or(due));
            }
            Ok(false) => {}
            Err(e) => {
                console_error!("retention prune failed: {e}");
                let retry = now + 300_000;
                next = Some(next.map(|t| t.min(retry)).unwrap_or(retry));
            }
        }
        // Keep an hourly wakeup while prunable history exists so retention
        // also runs for idle vaults.
        let has_history = scalar_i64(
            &sql,
            "SELECT EXISTS(SELECT 1 FROM file_versions v JOIN files f ON f.file_id = v.file_id \
             WHERE v.version_id != f.current_version_id) AS v",
            vec![],
        )?;
        if has_history != 0 {
            let last = kv_get(&sql, "last_retention_check")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let wake = (last + 3_600_000).max(now + 60_000);
            next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
        }

        match next {
            Some(t) => {
                let delay = (t - now).max(0) as u64;
                storage
                    .set_alarm(std::time::Duration::from_millis(delay))
                    .await?;
            }
            None => storage.delete_alarm().await?,
        }
        Response::empty()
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
        let vault_id = kv_get(&sql, "vault_id")?.unwrap_or_default();
        let mut hello_state = ws
            .deserialize_attachment::<HelloState>()?
            .unwrap_or(HelloState { hello: false });

        if msg_type == "hello" {
            hello_state.hello = true;
            let _ = ws.serialize_attachment(&hello_state);
            let cursor = latest_cursor(&sql);
            let ack = format!(
                "{{\"type\":\"hello_ack\",\"requestId\":{},\"cursor\":{},\"reauthenticateAfterMs\":{}}}",
                request_id_json, cursor, REAUTH_AFTER_MS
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
                let secret = jwt_secret(&self.env).unwrap_or_default();
                let verified = verify_jwt(token, &secret, "sync")
                    .ok()
                    .filter(|c| c.vlt.as_deref() == Some(vault_id.as_str()));
                let mut session_ok = verified.is_some();
                if let Some(c) = &verified {
                    if let Ok(db) = self.env.d1("DB") {
                        match db
                            .prepare("SELECT revoked_at FROM sessions WHERE id = ?1")
                            .bind(&[js(&c.sid)])?
                            .first::<RevokedRow>(None)
                            .await
                        {
                            Ok(Some(r)) if r.revoked_at.is_none() => {}
                            _ => session_ok = false,
                        }
                    } else {
                        session_ok = false;
                    }
                }
                if session_ok {
                    let ack = format!(
                        "{{\"type\":\"reauthenticated\",\"requestId\":{},\"reauthenticateAfterMs\":{}}}",
                        request_id_json, REAUTH_AFTER_MS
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
                let msg = format!(
                    "{{\"type\":\"session_error\",\"code\":\"bad_request\",\"message\":\"unknown message type: {}\"}}",
                    other.replace('"', "")
                );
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

#[derive(Debug, Serialize, Deserialize)]
struct HelloState {
    hello: bool,
}

impl SyncCoordinator {
    async fn dispatch_do(&self, req: Request) -> ApiResult<Response> {
        let path = req.path();
        let (vault_id, tail) =
            Self::parse_vault_path(&path).ok_or_else(|| ApiError::not_found("route not found"))?;
        let sql = self.state.storage().sql();
        if kv_get(&sql, "vault_id").ok().flatten().as_deref() != Some(vault_id.as_str()) {
            let _ = kv_set(&sql, "vault_id", &vault_id);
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
            (Method::Post, ["blobs", "missing"]) => self.handle_missing(req).await,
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

async fn parse_json_body<T: for<'de> Deserialize<'de>>(req: &mut Request) -> ApiResult<T> {
    parse_json_body_limited(req, 64 * 1024).await
}

async fn parse_json_body_limited<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
    max_bytes: usize,
) -> ApiResult<T> {
    let text = req
        .text()
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read body: {e}")))?;
    if text.len() > max_bytes {
        return Err(ApiError::bad_request("request body too large"));
    }
    if text.trim().is_empty() {
        return Err(ApiError::bad_request("request body is required"));
    }
    serde_json::from_str::<T>(&text)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
}

/// Which of `hashes` exist as live (non-GC-claimed) blobs, in batched IN
/// queries instead of one query per hash.
fn existing_blob_hashes(sql: &SqlStorage, hashes: &[String]) -> Result<HashSet<String>> {
    #[derive(Deserialize)]
    struct HashRow {
        hash: String,
    }
    let mut found = HashSet::new();
    for batch in hashes.chunks(100) {
        let placeholders = vec!["?"; batch.len()].join(",");
        let rows: Vec<HashRow> = sql_query(
            sql,
            &format!(
                "SELECT hash FROM blobs WHERE deleting_at IS NULL AND hash IN ({placeholders})"
            ),
            batch.iter().map(|h| sv_s(h)).collect(),
        )?;
        found.extend(rows.into_iter().map(|r| r.hash));
    }
    Ok(found)
}

fn parse_query(req: &Request) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(url) = req.url() {
        for (k, v) in url.query_pairs() {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Commit transaction
// ---------------------------------------------------------------------------

fn chunk_counts(chunks: &[String]) -> HashMap<&str, i64> {
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for h in chunks {
        *counts.entry(h.as_str()).or_insert(0) += 1;
    }
    counts
}

fn release_chunks(sql: &SqlStorage, chunks: &[String], now: i64) -> Result<()> {
    // Group by duplicate count so each group is a few batched UPDATEs
    // instead of one statement per chunk.
    let mut by_count: HashMap<i64, Vec<&str>> = HashMap::new();
    for (h, c) in chunk_counts(chunks) {
        by_count.entry(c).or_default().push(h);
    }
    for (count, hashes) in by_count {
        for batch in hashes.chunks(100) {
            let placeholders = vec!["?"; batch.len()].join(",");
            let mut binds = vec![sv_i(count), sv_i(now), sv_i(count), sv_i(count)];
            binds.extend(batch.iter().map(|h| sv_s(h)));
            sql_exec(
                sql,
                &format!(
                    "UPDATE blobs SET orphaned_at = CASE WHEN ref_count <= ? THEN ? ELSE orphaned_at END, \
                     ref_count = CASE WHEN ref_count <= ? THEN 0 ELSE ref_count - ? END \
                     WHERE hash IN ({placeholders})"
                ),
                binds,
            )?;
        }
    }
    Ok(())
}

fn acquire_chunks(sql: &SqlStorage, chunks: &[String]) -> Result<()> {
    let mut by_count: HashMap<i64, Vec<&str>> = HashMap::new();
    for (h, c) in chunk_counts(chunks) {
        by_count.entry(c).or_default().push(h);
    }
    for (count, hashes) in by_count {
        for batch in hashes.chunks(100) {
            let placeholders = vec!["?"; batch.len()].join(",");
            let mut binds = vec![sv_i(count)];
            binds.extend(batch.iter().map(|h| sv_s(h)));
            sql_exec(
                sql,
                &format!(
                    "UPDATE blobs SET ref_count = ref_count + ?, orphaned_at = NULL \
                     WHERE deleting_at IS NULL AND hash IN ({placeholders})"
                ),
                binds,
            )?;
        }
    }
    Ok(())
}

fn commit_tx(
    sql: &SqlStorage,
    body: &CommitRequest,
    device_id: &str,
    now: i64,
    results: &mut Vec<CommitResultItem>,
    cursor_cell: Rc<Cell<i64>>,
) -> ApiResult<()> {
    let map_sql = |e: Error| ApiError::internal(format!("sqlite error: {e}"));
    let current_cursor = latest_cursor(sql);

    for m in &body.mutations {
        if !validate_id(&m.file_id, "fil") {
            return Err(ApiError::bad_request("invalid file_id"));
        }
        if m.base_revision < 0 {
            return Err(ApiError::bad_request("base_revision must be >= 0"));
        }
        match m.op.as_str() {
            "upsert" => {
                let encrypted_path = m
                    .encrypted_path
                    .as_ref()
                    .ok_or_else(|| ApiError::bad_request("encrypted_path is required"))?;
                let path_hash = m
                    .path_hash
                    .as_ref()
                    .ok_or_else(|| ApiError::bad_request("path_hash is required"))?;
                let encrypted_meta = m
                    .encrypted_meta
                    .as_ref()
                    .ok_or_else(|| ApiError::bad_request("encrypted_meta is required"))?;
                let chunks = m
                    .chunks
                    .clone()
                    .ok_or_else(|| ApiError::bad_request("chunks is required"))?;
                let ciphertext_bytes = m
                    .ciphertext_bytes
                    .ok_or_else(|| ApiError::bad_request("ciphertext_bytes is required"))?;
                if ciphertext_bytes < 0 {
                    return Err(ApiError::bad_request("ciphertext_bytes must be >= 0"));
                }
                // Input bounds: metadata and chunk lists are stored in DO
                // SQLite and are not counted against the blob quota.
                if chunks.len() > 65_536 {
                    return Err(ApiError::bad_request("too many chunks in one mutation"));
                }
                if encrypted_path.len() > 8192 || encrypted_meta.len() > 65_536 {
                    return Err(ApiError::bad_request("encrypted metadata too large"));
                }
                if ciphertext_bytes > chunks.len() as i64 * DEFAULT_CHUNK_LIMIT as i64 {
                    return Err(ApiError::bad_request(
                        "ciphertext_bytes exceeds chunk capacity",
                    ));
                }
                validate_b64u_field(encrypted_path, "encrypted_path")?;
                validate_b64u_field(encrypted_meta, "encrypted_meta")?;
                if !is_sha256_hex(path_hash) {
                    return Err(ApiError::bad_request(
                        "path_hash must be lowercase sha256 hex",
                    ));
                }
                for h in &chunks {
                    if !is_sha256_hex(h) {
                        return Err(ApiError::bad_request(
                            "chunks must contain lowercase sha256 hashes",
                        ));
                    }
                }

                let existing = sql_one::<FileRow>(
                    sql,
                    "SELECT file_id, encrypted_path, path_hash, encrypted_meta, current_version_id, \
                     revision, ciphertext_bytes, deleted_at, updated_at FROM files WHERE file_id = ?",
                    vec![sv_s(&m.file_id)],
                )
                .map_err(map_sql)?;
                let is_new = existing.is_none();
                let current_revision = existing.as_ref().map(|f| f.revision).unwrap_or(0);
                if is_new && m.base_revision != 0 {
                    return Err(ApiError::bad_request("new files must use base_revision 0"));
                }
                if let Some(f) = &existing {
                    if m.base_revision != f.revision {
                        return Err(ApiError::stale_revision(
                            f.revision,
                            current_cursor,
                            m.base_revision,
                        ));
                    }
                }

                // Active path uniqueness check.
                let conflict = sql_one::<FileIdRow>(
                    sql,
                    "SELECT file_id FROM files WHERE path_hash = ? AND deleted_at IS NULL AND file_id != ?",
                    vec![sv_s(path_hash), sv_s(&m.file_id)],
                )
                .map_err(map_sql)?;
                if let Some(c) = conflict {
                    return Err(ApiError::path_conflict(
                        "path_hash is already used by an active file",
                        json!({ "path_hash": path_hash, "conflicting_file_id": c.file_id }),
                    ));
                }

                // All referenced chunks must have been uploaded.
                let mut seen = HashSet::new();
                let unique: Vec<String> = chunks
                    .iter()
                    .filter(|h| seen.insert((*h).clone()))
                    .cloned()
                    .collect();
                let existing_hashes = existing_blob_hashes(sql, &unique).map_err(map_sql)?;
                let missing: Vec<String> = unique
                    .into_iter()
                    .filter(|h| !existing_hashes.contains(h))
                    .collect();
                if !missing.is_empty() {
                    return Err(ApiError::missing_blobs(missing));
                }

                let new_revision = current_revision + 1;
                let version_id = new_id("ver");
                let chunks_json = serde_json::to_string(&chunks)
                    .map_err(|e| ApiError::internal(e.to_string()))?;

                // Acquire new chunk references first.
                acquire_chunks(sql, &chunks).map_err(map_sql)?;

                // Coalesce high frequency updates from the same device within 5 minutes.
                if let Some(f) = &existing {
                    if let Some(old) = sql_one::<VersionRow>(
                        sql,
                        "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                         ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                         FROM file_versions WHERE version_id = ?",
                        vec![sv_s(&f.current_version_id)],
                    )
                    .map_err(map_sql)?
                    {
                        if old.is_deleted == 0
                            && old.device_id == device_id
                            && now - old.created_at <= COALESCE_WINDOW_MS
                        {
                            sql_exec(
                                sql,
                                "DELETE FROM file_versions WHERE version_id = ?",
                                vec![sv_s(&old.version_id)],
                            )
                            .map_err(map_sql)?;
                            let old_chunks = parse_chunks(&old.chunks_json);
                            release_chunks(sql, &old_chunks, now).map_err(map_sql)?;
                        }
                    }
                }

                sql_exec(
                    sql,
                    "INSERT INTO file_versions (version_id, file_id, revision, encrypted_path, path_hash, \
                     encrypted_meta, ciphertext_bytes, chunks_json, device_id, is_deleted, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                    vec![
                        sv_s(&version_id),
                        sv_s(&m.file_id),
                        sv_i(new_revision),
                        sv_s(encrypted_path),
                        sv_s(path_hash),
                        sv_s(encrypted_meta),
                        sv_i(ciphertext_bytes),
                        sv_s(&chunks_json),
                        sv_s(device_id),
                        sv_i(now),
                    ],
                )
                .map_err(map_sql)?;

                sql_exec(
                    sql,
                    "INSERT INTO files (file_id, encrypted_path, path_hash, encrypted_meta, \
                     current_version_id, revision, ciphertext_bytes, deleted_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?) \
                     ON CONFLICT(file_id) DO UPDATE SET encrypted_path = excluded.encrypted_path, \
                     path_hash = excluded.path_hash, encrypted_meta = excluded.encrypted_meta, \
                     current_version_id = excluded.current_version_id, revision = excluded.revision, \
                     ciphertext_bytes = excluded.ciphertext_bytes, deleted_at = NULL, \
                     updated_at = excluded.updated_at",
                    vec![
                        sv_s(&m.file_id),
                        sv_s(encrypted_path),
                        sv_s(path_hash),
                        sv_s(encrypted_meta),
                        sv_s(&version_id),
                        sv_i(new_revision),
                        sv_i(ciphertext_bytes),
                        sv_i(now),
                    ],
                )
                .map_err(map_sql)?;

                sql_exec(
                    sql,
                    "INSERT INTO changelog (file_id, version_id, op, revision, encrypted_path, path_hash, \
                     encrypted_meta, ciphertext_bytes, chunks_json, created_at) \
                     VALUES (?, ?, 'upsert', ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        sv_s(&m.file_id),
                        sv_s(&version_id),
                        sv_i(new_revision),
                        sv_s(encrypted_path),
                        sv_s(path_hash),
                        sv_s(encrypted_meta),
                        sv_i(ciphertext_bytes),
                        sv_s(&chunks_json),
                        sv_i(now),
                    ],
                )
                .map_err(map_sql)?;
                let cursor =
                    scalar_i64(sql, "SELECT last_insert_rowid() AS v", vec![]).map_err(map_sql)?;
                cursor_cell.set(cursor);
                results.push(CommitResultItem {
                    file_id: m.file_id.clone(),
                    version_id,
                    revision: new_revision,
                    status: "committed".to_string(),
                });
            }
            "delete" => {
                let existing = sql_one::<FileRow>(
                    sql,
                    "SELECT file_id, encrypted_path, path_hash, encrypted_meta, current_version_id, \
                     revision, ciphertext_bytes, deleted_at, updated_at FROM files WHERE file_id = ?",
                    vec![sv_s(&m.file_id)],
                )
                .map_err(map_sql)?;
                let Some(f) = existing else {
                    return Err(ApiError::not_found("file not found"));
                };
                if m.base_revision != f.revision {
                    return Err(ApiError::stale_revision(
                        f.revision,
                        current_cursor,
                        m.base_revision,
                    ));
                }
                let new_revision = f.revision + 1;
                let version_id = new_id("ver");
                sql_exec(
                    sql,
                    "INSERT INTO file_versions (version_id, file_id, revision, encrypted_path, path_hash, \
                     encrypted_meta, ciphertext_bytes, chunks_json, device_id, is_deleted, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?, 1, ?)",
                    vec![
                        sv_s(&version_id),
                        sv_s(&m.file_id),
                        sv_i(new_revision),
                        sv_s(&f.encrypted_path),
                        sv_s(&f.path_hash),
                        sv_s(&f.encrypted_meta),
                        sv_i(f.ciphertext_bytes),
                        sv_s(device_id),
                        sv_i(now),
                    ],
                )
                .map_err(map_sql)?;
                sql_exec(
                    sql,
                    "UPDATE files SET deleted_at = ?, current_version_id = ?, revision = ?, updated_at = ? \
                     WHERE file_id = ?",
                    vec![
                        sv_i(now),
                        sv_s(&version_id),
                        sv_i(new_revision),
                        sv_i(now),
                        sv_s(&m.file_id),
                    ],
                )
                .map_err(map_sql)?;
                sql_exec(
                    sql,
                    "INSERT INTO changelog (file_id, version_id, op, revision, encrypted_path, path_hash, \
                     encrypted_meta, ciphertext_bytes, chunks_json, created_at) \
                     VALUES (?, ?, 'delete', ?, ?, ?, ?, ?, '[]', ?)",
                    vec![
                        sv_s(&m.file_id),
                        sv_s(&version_id),
                        sv_i(new_revision),
                        sv_s(&f.encrypted_path),
                        sv_s(&f.path_hash),
                        sv_s(&f.encrypted_meta),
                        sv_i(f.ciphertext_bytes),
                        sv_i(now),
                    ],
                )
                .map_err(map_sql)?;
                let cursor =
                    scalar_i64(sql, "SELECT last_insert_rowid() AS v", vec![]).map_err(map_sql)?;
                cursor_cell.set(cursor);
                results.push(CommitResultItem {
                    file_id: m.file_id.clone(),
                    version_id,
                    revision: new_revision,
                    status: "deleted".to_string(),
                });
            }
            _ => {
                return Err(ApiError::bad_request(
                    "mutation op must be upsert or delete",
                ));
            }
        }
    }

    mark_stats_dirty(sql, now).map_err(map_sql)?;
    let _ = schedule_stats_flush(sql, now);
    Ok(())
}

// ---------------------------------------------------------------------------
// Restore transaction
// ---------------------------------------------------------------------------

fn restore_tx(
    sql: &SqlStorage,
    file_id: &str,
    body: &RestoreRequest,
    now: i64,
) -> ApiResult<RestoreResponse> {
    let map_sql = |e: Error| ApiError::internal(format!("sqlite error: {e}"));
    let current_cursor = latest_cursor(sql);
    let file = sql_one::<FileRow>(
        sql,
        "SELECT file_id, encrypted_path, path_hash, encrypted_meta, current_version_id, \
         revision, ciphertext_bytes, deleted_at, updated_at FROM files WHERE file_id = ?",
        vec![sv_s(file_id)],
    )
    .map_err(map_sql)?
    .ok_or_else(|| ApiError::not_found("file not found"))?;
    let target = sql_one::<VersionRow>(
        sql,
        "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
         ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
         FROM file_versions WHERE version_id = ? AND file_id = ?",
        vec![sv_s(&body.target_version_id), sv_s(file_id)],
    )
    .map_err(map_sql)?
    .ok_or_else(|| ApiError::not_found("target version not found"))?;
    if target.is_deleted != 0 {
        return Err(ApiError::bad_request(
            "cannot restore a tombstone version; use the last content version id",
        ));
    }
    if body.expected_revision != file.revision {
        return Err(ApiError::stale_revision(
            file.revision,
            current_cursor,
            body.expected_revision,
        ));
    }
    let (new_encrypted_path, new_path_hash) =
        match (&body.override_encrypted_path, &body.override_path_hash) {
            (Some(p), Some(h)) => (p.clone(), h.clone()),
            _ => (target.encrypted_path.clone(), target.path_hash.clone()),
        };
    let conflict = sql_one::<FileIdRow>(
        sql,
        "SELECT file_id FROM files WHERE path_hash = ? AND deleted_at IS NULL AND file_id != ?",
        vec![sv_s(&new_path_hash), sv_s(file_id)],
    )
    .map_err(map_sql)?;
    if let Some(c) = conflict {
        return Err(ApiError::path_conflict(
            "path_hash is already used by an active file",
            json!({ "path_hash": new_path_hash, "conflicting_file_id": c.file_id }),
        ));
    }
    let chunks = parse_chunks(&target.chunks_json);
    acquire_chunks(sql, &chunks).map_err(map_sql)?;

    let new_revision = file.revision + 1;
    let new_version_id = new_id("ver");
    sql_exec(
        sql,
        "INSERT INTO file_versions (version_id, file_id, revision, encrypted_path, path_hash, \
         encrypted_meta, ciphertext_bytes, chunks_json, device_id, is_deleted, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        vec![
            sv_s(&new_version_id),
            sv_s(file_id),
            sv_i(new_revision),
            sv_s(&new_encrypted_path),
            sv_s(&new_path_hash),
            sv_s(&target.encrypted_meta),
            sv_i(target.ciphertext_bytes),
            sv_s(&target.chunks_json),
            sv_s(&body.device_id),
            sv_i(now),
        ],
    )
    .map_err(map_sql)?;
    sql_exec(
        sql,
        "UPDATE files SET encrypted_path = ?, path_hash = ?, encrypted_meta = ?, \
         current_version_id = ?, revision = ?, ciphertext_bytes = ?, deleted_at = NULL, \
         updated_at = ? WHERE file_id = ?",
        vec![
            sv_s(&new_encrypted_path),
            sv_s(&new_path_hash),
            sv_s(&target.encrypted_meta),
            sv_s(&new_version_id),
            sv_i(new_revision),
            sv_i(target.ciphertext_bytes),
            sv_i(now),
            sv_s(file_id),
        ],
    )
    .map_err(map_sql)?;
    sql_exec(
        sql,
        "INSERT INTO changelog (file_id, version_id, op, revision, encrypted_path, path_hash, \
         encrypted_meta, ciphertext_bytes, chunks_json, created_at) \
         VALUES (?, ?, 'restore', ?, ?, ?, ?, ?, ?, ?)",
        vec![
            sv_s(file_id),
            sv_s(&new_version_id),
            sv_i(new_revision),
            sv_s(&new_encrypted_path),
            sv_s(&new_path_hash),
            sv_s(&target.encrypted_meta),
            sv_i(target.ciphertext_bytes),
            sv_s(&target.chunks_json),
            sv_i(now),
        ],
    )
    .map_err(map_sql)?;
    let cursor = scalar_i64(sql, "SELECT last_insert_rowid() AS v", vec![]).map_err(map_sql)?;
    mark_stats_dirty(sql, now).map_err(map_sql)?;
    let _ = schedule_stats_flush(sql, now);
    Ok(RestoreResponse {
        file_id: file_id.to_string(),
        restored_from_version_id: body.target_version_id.clone(),
        new_version_id,
        new_revision,
        cursor,
    })
}

// ---------------------------------------------------------------------------
// Purge
// ---------------------------------------------------------------------------

fn validate_purge_request(body: &PurgeRequest) -> ApiResult<()> {
    match body.mode.as_str() {
        "all_history" | "deleted_only" => Ok(()),
        "older_than_days" => {
            if body.days.unwrap_or(0) <= 0 {
                return Err(ApiError::bad_request("days must be a positive integer"));
            }
            Ok(())
        }
        "keep_latest" => {
            if body.keep_count.unwrap_or(-1) < 0 {
                return Err(ApiError::bad_request("keep_count must be >= 0"));
            }
            Ok(())
        }
        "file_history" => {
            let file_id = body
                .file_id
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("file_id is required"))?;
            if !validate_id(file_id, "fil") {
                return Err(ApiError::bad_request("invalid file_id"));
            }
            let ids = body
                .version_ids
                .as_ref()
                .ok_or_else(|| ApiError::bad_request("version_ids is required"))?;
            if ids.is_empty() {
                return Err(ApiError::bad_request("version_ids must not be empty"));
            }
            for v in ids {
                if !validate_id(v, "ver") {
                    return Err(ApiError::bad_request("invalid version_id"));
                }
            }
            Ok(())
        }
        _ => Err(ApiError::bad_request("invalid purge mode")),
    }
}

fn select_purge_versions(
    sql: &SqlStorage,
    body: &PurgeRequest,
    now: i64,
) -> Result<(Vec<VersionRow>, Vec<String>)> {
    match body.mode.as_str() {
        "all_history" => {
            let rows = sql_query::<VersionRow>(
                sql,
                "SELECT v.version_id, v.file_id, v.revision, v.encrypted_path, v.path_hash, \
                 v.encrypted_meta, v.ciphertext_bytes, v.chunks_json, v.device_id, v.is_deleted, \
                 v.created_at FROM file_versions v JOIN files f ON f.file_id = v.file_id \
                 WHERE v.version_id != f.current_version_id",
                vec![],
            )?;
            Ok((rows, vec![]))
        }
        "older_than_days" => {
            let days = body.days.unwrap_or(0);
            let cutoff = now - days * 86_400_000;
            let rows = sql_query::<VersionRow>(
                sql,
                "SELECT v.version_id, v.file_id, v.revision, v.encrypted_path, v.path_hash, \
                 v.encrypted_meta, v.ciphertext_bytes, v.chunks_json, v.device_id, v.is_deleted, \
                 v.created_at FROM file_versions v JOIN files f ON f.file_id = v.file_id \
                 WHERE v.version_id != f.current_version_id AND v.created_at < ?",
                vec![sv_i(cutoff)],
            )?;
            Ok((rows, vec![]))
        }
        "keep_latest" => {
            let keep = body.keep_count.unwrap_or(0).max(0) as usize;
            #[derive(Deserialize)]
            struct FileRef {
                file_id: String,
                current_version_id: String,
            }
            let files =
                sql_query::<FileRef>(sql, "SELECT file_id, current_version_id FROM files", vec![])?;
            let mut selected = Vec::new();
            for f in files {
                let versions = sql_query::<VersionRow>(
                    sql,
                    "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                     ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                     FROM file_versions WHERE file_id = ? ORDER BY revision DESC",
                    vec![sv_s(&f.file_id)],
                )?;
                let history: Vec<VersionRow> = versions
                    .into_iter()
                    .filter(|v| v.version_id != f.current_version_id)
                    .collect();
                for v in history.into_iter().skip(keep) {
                    selected.push(v);
                }
            }
            Ok((selected, vec![]))
        }
        "deleted_only" => {
            #[derive(Deserialize)]
            struct FileRef {
                file_id: String,
            }
            let files = sql_query::<FileRef>(
                sql,
                "SELECT file_id FROM files WHERE deleted_at IS NOT NULL",
                vec![],
            )?;
            let mut selected = Vec::new();
            let mut deleted_ids = Vec::new();
            for f in files {
                let versions = sql_query::<VersionRow>(
                    sql,
                    "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                     ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                     FROM file_versions WHERE file_id = ?",
                    vec![sv_s(&f.file_id)],
                )?;
                selected.extend(versions);
                deleted_ids.push(f.file_id);
            }
            Ok((selected, deleted_ids))
        }
        "file_history" => {
            let file_id = body.file_id.clone().unwrap_or_default();
            let wanted: HashSet<String> = body
                .version_ids
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let file = sql_one::<FileRef>(
                sql,
                "SELECT file_id, current_version_id FROM files WHERE file_id = ?",
                vec![sv_s(&file_id)],
            )?;
            let Some(file) = file else {
                return Err(Error::RustError("file not found".into()));
            };
            let versions = sql_query::<VersionRow>(
                sql,
                "SELECT version_id, file_id, revision, encrypted_path, path_hash, encrypted_meta, \
                 ciphertext_bytes, chunks_json, device_id, is_deleted, created_at \
                 FROM file_versions WHERE file_id = ?",
                vec![sv_s(&file_id)],
            )?;
            let selected = versions
                .into_iter()
                .filter(|v| {
                    wanted.contains(&v.version_id) && v.version_id != file.current_version_id
                })
                .collect();
            Ok((selected, vec![]))
        }
        _ => Err(Error::RustError("invalid purge mode".into())),
    }
}

#[derive(Debug, Deserialize)]
struct FileRef {
    #[allow(dead_code)]
    file_id: String,
    current_version_id: String,
}

fn compute_reclaimable(sql: &SqlStorage, versions: &[VersionRow]) -> Result<i64> {
    let mut occurrences: HashMap<String, i64> = HashMap::new();
    for v in versions {
        for h in parse_chunks(&v.chunks_json) {
            *occurrences.entry(h).or_insert(0) += 1;
        }
    }
    let mut total = 0i64;
    for (hash, occ) in occurrences {
        if let Some(blob) = sql_one::<BlobRow>(
            sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at FROM blobs WHERE hash = ?",
            vec![sv_s(&hash)],
        )? {
            if blob.ref_count - occ <= 0 {
                total += blob.size_bytes;
            }
        }
    }
    Ok(total)
}

fn purge_apply(
    sql: &SqlStorage,
    versions: &[VersionRow],
    deleted_file_ids: &[String],
    now: i64,
) -> Result<()> {
    for v in versions {
        let chunks = parse_chunks(&v.chunks_json);
        release_chunks(sql, &chunks, now)?;
        sql_exec(
            sql,
            "DELETE FROM file_versions WHERE version_id = ?",
            vec![sv_s(&v.version_id)],
        )?;
    }
    for file_id in deleted_file_ids {
        sql_exec(
            sql,
            "DELETE FROM files WHERE file_id = ? AND deleted_at IS NOT NULL",
            vec![sv_s(file_id)],
        )?;
    }
    mark_stats_dirty(sql, now)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_chunks_tolerates_garbage() {
        assert_eq!(parse_chunks("[\"a\",\"b\"]"), vec!["a", "b"]);
        assert!(parse_chunks("[]").is_empty());
        assert!(parse_chunks("not json").is_empty());
        assert!(parse_chunks("{\"a\":1}").is_empty());
    }

    #[test]
    fn chunk_counts_counts_duplicates() {
        let chunks: Vec<String> = ["a", "b", "a", "a", "c"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let counts = chunk_counts(&chunks);
        assert_eq!(counts["a"], 3);
        assert_eq!(counts["b"], 1);
        assert_eq!(counts.len(), 3);
        assert!(chunk_counts(&[]).is_empty());
    }
}
