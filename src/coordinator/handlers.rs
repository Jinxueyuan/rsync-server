use super::*;

impl SyncCoordinator {
    pub(super) fn init_schema(sql: &SqlStorage) -> Result<()> {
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

    pub(super) async fn broadcast_cursor(&self, cursor: i64, exclude_device: Option<&str>) {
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

    pub(super) fn parse_vault_path(path: &str) -> Option<(String, Vec<String>)> {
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

    pub(super) async fn handle_websocket(
        &self,
        req: Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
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
                .bind(&[js(&claims.sid)])?
                .first::<RevokedRow>(None)
                .await?;
            match row {
                Some(r) if r.revoked_at.is_none() => {}
                _ => return Err(ApiError::session_revoked("session revoked")),
            }
        }

        let pair = WebSocketPair::new()?;
        let tag = format!("dev:{}", claims.dev);
        self.state.accept_websocket_with_tags(&pair.server, &[&tag]);
        let _ = pair
            .server
            .serialize_attachment(HelloState { hello: false });
        let mut resp = Response::from_websocket(pair.client)?;
        let _ = resp.headers_mut().set("Sec-WebSocket-Protocol", "sync.v1");
        Ok(resp)
    }

    pub(super) async fn handle_commit(
        &self,
        mut req: Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
        // 50 mutations x up to 65536 chunk hashes needs a larger cap.
        let body: CommitRequest = parse_json_body_limited(&mut req, MAX_COMMIT_BODY_BYTES).await?;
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
        let device_id = body.device_id.clone();
        let device_for_broadcast = device_id.clone();
        let sql_tx = sql.clone();
        let (results, cursor) = run_tx(&storage, "commit", move || {
            let mut results = Vec::new();
            let cursor_cell = Rc::new(Cell::new(0i64));
            commit_tx(
                &sql_tx,
                &body,
                &device_id,
                now,
                &mut results,
                cursor_cell.clone(),
            )?;
            Ok((results, cursor_cell.get()))
        })?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        self.broadcast_cursor(cursor, Some(&device_for_broadcast))
            .await;
        let _ = vault_id;
        let payload = CommitResponse { cursor, results };
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    pub(super) async fn handle_changes(
        &self,
        req: &Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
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
        ?;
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
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    pub(super) async fn handle_versions(
        &self,
        req: &Request,
        file_id: &str,
    ) -> ApiResult<Response> {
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
        )?;
        let Some(file) = file else {
            return Err(ApiError::not_found("file not found"));
        };
        let rows = if let Some(before) = before_revision {
            sql_query::<VersionRow>(
                &sql,
                &format!("SELECT {VERSION_COLUMNS} FROM file_versions WHERE file_id = ? AND revision < ? \
                 ORDER BY revision DESC LIMIT ?"),
                vec![sv_s(file_id), sv_i(before), sv_i(limit + 1)],
            )
        } else {
            sql_query::<VersionRow>(
                &sql,
                &format!("SELECT {VERSION_COLUMNS} FROM file_versions WHERE file_id = ? ORDER BY revision DESC LIMIT ?"),
                vec![sv_s(file_id), sv_i(limit + 1)],
            )
        }?;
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
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    pub(super) async fn handle_deleted(&self, req: &Request) -> ApiResult<Response> {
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
        }?;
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
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    pub(super) async fn handle_restore(
        &self,
        mut req: Request,
        file_id: &str,
    ) -> ApiResult<Response> {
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
        let sql_tx = sql.clone();
        let file_id_owned = file_id.to_string();
        let device_for_broadcast = body.device_id.clone();
        let resp = run_tx(&storage, "restore", move || {
            restore_tx(&sql_tx, &file_id_owned, &body, now)
        })?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        self.broadcast_cursor(resp.cursor, Some(&device_for_broadcast))
            .await;
        Ok(json_response(&serde_json::to_value(&resp)?, 200))
    }

    pub(super) async fn handle_purge(
        &self,
        mut req: Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
        let body: PurgeRequest = parse_json_body(&mut req).await?;
        validate_purge_request(&body)?;
        let now = now_ms();
        let storage = self.state.storage();
        let sql = storage.sql();
        let selected = select_purge_versions(&sql, &body, now)?;
        let (versions, deleted_file_ids) = selected;
        let reclaimable = compute_reclaimable(&sql, &versions)?;
        let deleted_versions = versions.len() as i64;
        if body.dry_run {
            let payload = PurgeResponse {
                dry_run: true,
                deleted_versions,
                reclaimable_bytes: reclaimable,
                status: "dry_run".to_string(),
            };
            return Ok(json_response(&serde_json::to_value(&payload)?, 200));
        }
        let sql_tx = sql.clone();
        run_tx(&storage, "purge", move || {
            purge_apply(&sql_tx, &versions, &deleted_file_ids, now)
                .map_err(|e| ApiError::internal(e.to_string()))
        })?;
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
        Ok(json_response(&serde_json::to_value(&payload)?, 202))
    }

    pub(super) async fn handle_purge_status(&self) -> ApiResult<Response> {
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
        )?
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
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    pub(super) async fn handle_missing(&self, mut req: Request) -> ApiResult<Response> {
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
        let existing = existing_blob_hashes(&sql, &unique)?;
        let missing: Vec<String> = unique
            .into_iter()
            .filter(|h| !existing.contains(h))
            .collect();
        Ok(json_response(&json!({ "missing": missing }), 200))
    }

    pub(super) async fn handle_blob_register(
        &self,
        hash: &str,
        mut req: Request,
    ) -> ApiResult<Response> {
        if !is_sha256_hex(hash) {
            return Err(ApiError::bad_request("invalid sha256 hash"));
        }
        let body: BlobRegisterRequest = parse_json_body(&mut req).await?;
        if body.size_bytes < 0 || body.size_bytes as usize > MAX_CHUNK_BYTES {
            return Err(ApiError::bad_request("invalid blob size_bytes"));
        }
        let now = now_ms();
        let sql = self.state.storage().sql();
        let existing = sql_one::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at FROM blobs WHERE hash = ?",
            vec![sv_s(hash)],
        )
        ?;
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
                ?;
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
        )?;
        mark_stats_dirty(&sql, now)?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        Ok(json_response(
            &json!({ "hash": hash, "size_bytes": body.size_bytes, "exists": false }),
            201,
        ))
    }

    pub(super) async fn handle_lease(&self, hash: &str, mut req: Request) -> ApiResult<Response> {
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
        ?;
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
        )?;
        Ok(json_response(&json!({ "ok": true }), 200))
    }

    pub(super) async fn handle_vault_delete(&self, vault_id: &str) -> ApiResult<Response> {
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
        done?;
        let _ = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, now + 1000).await;
        let _ = vault_id;
        Ok(json_response(&json!({ "status": "deleting" }), 200))
    }
}
