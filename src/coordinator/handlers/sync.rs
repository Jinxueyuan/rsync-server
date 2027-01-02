use super::super::*;

impl SyncCoordinator {
    pub(in crate::coordinator) async fn handle_websocket(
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
        let mut has_v1 = false;
        for part in protocols_raw.split(',') {
            let p = part.trim();
            if p == "sync.v1" {
                has_v1 = true;
            }
            if let Some(t) = p.strip_prefix("sync.auth.") {
                if token.is_some() {
                    return Err(ApiError::bad_request("multiple sync.auth subprotocols"));
                }
                token = Some(t.to_string());
            }
        }
        if !has_v1 {
            return Err(ApiError::bad_request("missing sync.v1 subprotocol"));
        }
        let token = token.ok_or_else(|| ApiError::unauthorized("missing sync.auth subprotocol"))?;
        let secret = jwt_secret(&self.env)?;
        let claims = verify_jwt(&token, &secret, "sync")
            .map_err(|e| ApiError::unauthorized(e.to_string()))?;
        if claims.vlt.as_deref() != Some(vault_id) {
            return Err(ApiError::forbidden("sync token vault mismatch"));
        }
        // Ensure the underlying session is live and the vault still exists
        // (fail closed on any doubt).
        let db = self.env.d1("DB")?;
        #[derive(Deserialize)]
        struct LiveRow {
            revoked_at: Option<i64>,
            expires_at: i64,
            platform: String,
            session_user_id: String,
            user_disabled_at: Option<i64>,
            vault_deleted_at: Option<i64>,
            vault_id: Option<String>,
            vault_user_id: Option<String>,
        }
        let row = db
            .prepare(
                "SELECT s.revoked_at AS revoked_at, s.expires_at AS expires_at, \
                 s.platform AS platform, s.user_id AS session_user_id, \
                 u.disabled_at AS user_disabled_at, \
                 v.deleted_at AS vault_deleted_at, v.id AS vault_id, v.user_id AS vault_user_id \
                 FROM sessions s JOIN users u ON u.id = s.user_id \
                 LEFT JOIN vaults v ON v.id = ?2 WHERE s.id = ?1",
            )
            .bind(&[js(&claims.sid), js(vault_id)])?
            .first::<LiveRow>(None)
            .await?;
        match row {
            Some(r)
                if r.revoked_at.is_none()
                    && r.expires_at > now_ms()
                    && r.user_disabled_at.is_none()
                    && r.platform != "web"
                    && r.session_user_id == claims.sub
                    && r.vault_id.is_some()
                    && r.vault_deleted_at.is_none()
                    && r.vault_user_id.as_deref() == Some(r.session_user_id.as_str()) => {}
            _ => return Err(ApiError::session_revoked("session revoked")),
        }

        // Sync tokens are single-use at handshake (jti consumed here);
        // reauthenticate may reuse a token, and pre-jti tokens still work.
        if let Some(jti) = &claims.jti {
            let sql = self.state.storage().sql();
            let key = format!("jti:{jti}");
            if kv_get(&sql, &key).ok().flatten().is_some() {
                return Err(ApiError::session_revoked("sync token already used"));
            }
            let _ = kv_set(&sql, &key, &claims.exp.to_string());
        }
        if self.state.get_websockets().len() >= 20 {
            return Err(ApiError::new(
                429,
                "rate_limited",
                "too many websocket connections for this vault",
            ));
        }
        let pair = WebSocketPair::new()?;
        let tag = format!("dev:{}", claims.dev);
        let sid_tag = format!("sid:{}", claims.sid);
        self.state
            .accept_websocket_with_tags(&pair.server, &[&tag, &sid_tag]);
        let _ = pair.server.serialize_attachment(HelloState {
            hello: false,
            session_id: claims.sid.clone(),
            device_id: claims.dev.clone(),
            auth_expires_at: now_ms() + socket_auth_seconds(&self.env) * 1000,
        });
        let mut resp = Response::from_websocket(pair.client)?;
        let _ = resp.headers_mut().set("Sec-WebSocket-Protocol", "sync.v1");
        Ok(resp)
    }

    pub(in crate::coordinator) async fn handle_commit(
        &self,
        mut req: Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
        // 50 mutations x up to 65536 chunk hashes needs a larger cap.
        let body: CommitRequest = parse_json_body_limited(&mut req, MAX_COMMIT_BODY_BYTES).await?;
        if !validate_id(&body.device_id, "dev") {
            return Err(ApiError::bad_request("device_id must be dev_<ULID>"));
        }
        check_session_device(&req, &body.device_id)?;
        if body.mutations.is_empty() || body.mutations.len() > 50 {
            return Err(ApiError::bad_request(
                "mutations must contain between 1 and 50 items",
            ));
        }
        let idempotency_key = match &body.idempotency_key {
            Some(k) => {
                let trimmed = k.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 128
                    || !trimmed.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(ApiError::bad_request("invalid idempotency_key"));
                }
                Some(format!("{}:{}", body.device_id, trimmed))
            }
            None => None,
        };
        let request_hash = serde_json::to_vec(&body.mutations)
            .map(|b| sha256_hex(&b))
            .unwrap_or_default();
        let now = now_ms();
        let storage = self.state.storage();
        let sql = storage.sql();
        let device_id = body.device_id.clone();
        let device_for_broadcast = device_id.clone();
        let sql_tx = sql.clone();
        let idem_key_tx = idempotency_key.clone();
        let req_hash_tx = request_hash.clone();
        let (payload_val, cursor, replayed) = run_tx(&storage, "commit", move || {
            if let Some(ref key) = idem_key_tx {
                #[derive(Deserialize)]
                struct IdemRow {
                    response_json: String,
                    request_hash: Option<String>,
                    created_at: i64,
                }
                if let Some(row) = sql_one::<IdemRow>(
                    &sql_tx,
                    "SELECT response_json, request_hash, created_at FROM commit_idempotency WHERE idempotency_key = ?",
                    vec![sv_s(key)],
                )? {
                    if now - row.created_at <= COMMIT_IDEMPOTENCY_TTL_MS {
                        if let Some(ref stored_hash) = row.request_hash {
                            if stored_hash != &req_hash_tx {
                                return Err(ApiError::conflict(
                                    "idempotency_key was already used with a different commit payload",
                                ));
                            }
                        }
                        let cached: Value = serde_json::from_str(&row.response_json)?;
                        let cached_cursor = cached
                            .get("cursor")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        return Ok((cached, cached_cursor, true));
                    }
                }
            }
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
            let cursor = cursor_cell.get();
            let payload = CommitResponse { cursor, results };
            let payload_val = serde_json::to_value(&payload)?;
            if let Some(ref key) = idem_key_tx {
                sql_exec(
                    &sql_tx,
                    "INSERT OR REPLACE INTO commit_idempotency (idempotency_key, response_json, request_hash, created_at) \
                     VALUES (?, ?, ?, ?)",
                    vec![
                        sv_s(key),
                        sv_s(&payload_val.to_string()),
                        sv_s(&req_hash_tx),
                        sv_i(now),
                    ],
                )?;
            }
            Ok((payload_val, cursor, false))
        })?;
        if !replayed {
            let due = schedule_stats_flush(&sql, now);
            ensure_alarm_at(&self.state, due).await;
            self.broadcast_cursor(cursor, Some(&device_for_broadcast))
                .await;
        }
        let _ = vault_id;
        Ok(json_response(&payload_val, 200))
    }

    pub(in crate::coordinator) async fn handle_changes(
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
        if after_cursor > 0 {
            let min_cursor = scalar_i64(
                &sql,
                "SELECT COALESCE(MIN(cursor), 0) AS v FROM changelog",
                vec![],
            )
            .unwrap_or(0);
            if min_cursor > 0 && after_cursor < min_cursor - 1 {
                return Err(ApiError::new(
                    410,
                    "cursor_expired",
                    "cursor is older than the retained changelog window; full resync required",
                ));
            }
        }
        #[derive(Deserialize)]
        struct ChangeRow {
            cursor: i64,
            op: String,
            file_id: String,
            version_id: String,
            revision: i64,
            encrypted_path: Option<String>,
            path_hash: Option<String>,
            encrypted_meta: Option<String>,
            ciphertext_bytes: Option<i64>,
            chunks_json: Option<String>,
            deleted_at: Option<i64>,
            updated_at: i64,
        }
        let rows = sql_query::<ChangeRow>(
            &sql,
            "SELECT c.cursor AS cursor, c.op AS op, c.file_id AS file_id, c.version_id AS version_id, \
             COALESCE(c.revision, v.revision, 0) AS revision, \
             COALESCE(c.encrypted_path, v.encrypted_path) AS encrypted_path, \
             COALESCE(c.path_hash, v.path_hash) AS path_hash, \
             COALESCE(c.encrypted_meta, v.encrypted_meta) AS encrypted_meta, \
             COALESCE(c.ciphertext_bytes, v.ciphertext_bytes) AS ciphertext_bytes, \
             COALESCE(c.chunks_json, v.chunks_json) AS chunks_json, \
             CASE WHEN c.op = 'delete' OR v.is_deleted = 1 THEN c.created_at ELSE NULL END AS deleted_at, \
             c.created_at AS updated_at \
             FROM changelog c LEFT JOIN file_versions v ON v.version_id = c.version_id \
             WHERE c.cursor > ? ORDER BY c.cursor ASC LIMIT ?",
            vec![sv_i(after_cursor), sv_i(limit + 1)],
        )
        ?;
        // Byte-bounded page: a limit-count page of large snapshots could
        // otherwise reach hundreds of MB in one response.
        let mut byte_budget: i64 = 4 * 1024 * 1024;
        let mut taken = 0usize;
        for r in &rows {
            if taken >= limit as usize {
                break;
            }
            let size = (r.encrypted_path.as_deref().map_or(0, str::len)
                + r.encrypted_meta.as_deref().map_or(0, str::len)
                + r.chunks_json.as_deref().map_or(0, str::len)) as i64;
            if taken > 0 && size > byte_budget {
                break;
            }
            byte_budget -= size;
            taken += 1;
        }
        let has_more = rows.len() > taken;
        let changes: Vec<ChangeItem> = rows
            .into_iter()
            .take(taken)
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
                chunks: r.chunks_json.as_deref().map(parse_chunks),
                deleted_at: r.deleted_at,
                updated_at: r.updated_at,
            })
            .collect();
        let payload = ChangesResponse {
            latest_cursor: latest,
            has_more,
            changes,
        };
        let _ = vault_id;
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }

    /// Paginated snapshot of all active (non-deleted) files for initial sync
    /// on new devices and full resync after 410 cursor_expired. Reading from
    /// `files` avoids missing older files whose changelog entries aged out
    /// of the 180-day retention window.
    pub(in crate::coordinator) async fn handle_snapshot(
        &self,
        req: &Request,
    ) -> ApiResult<Response> {
        let params = parse_query(req);
        let after_file_id = match params.get("after_file_id") {
            Some(v) if !v.is_empty() => {
                if !validate_id(v, "fil") {
                    return Err(ApiError::bad_request("invalid after_file_id"));
                }
                Some(v.clone())
            }
            _ => None,
        };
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
        let snapshot_cursor = latest_cursor(&sql);
        #[derive(Deserialize)]
        struct SnapshotRow {
            file_id: String,
            version_id: String,
            revision: i64,
            encrypted_path: String,
            path_hash: String,
            encrypted_meta: String,
            ciphertext_bytes: i64,
            chunks_json: String,
            updated_at: i64,
        }
        let rows = if let Some(after) = after_file_id {
            sql_query::<SnapshotRow>(
                &sql,
                "SELECT f.file_id AS file_id, f.current_version_id AS version_id, \
                 f.revision AS revision, f.encrypted_path AS encrypted_path, \
                 f.path_hash AS path_hash, f.encrypted_meta AS encrypted_meta, \
                 f.ciphertext_bytes AS ciphertext_bytes, \
                 COALESCE(v.chunks_json, '[]') AS chunks_json, f.updated_at AS updated_at \
                 FROM files f LEFT JOIN file_versions v ON v.version_id = f.current_version_id \
                 WHERE f.deleted_at IS NULL AND f.file_id > ? \
                 ORDER BY f.file_id ASC LIMIT ?",
                vec![sv_s(&after), sv_i(limit + 1)],
            )?
        } else {
            sql_query::<SnapshotRow>(
                &sql,
                "SELECT f.file_id AS file_id, f.current_version_id AS version_id, \
                 f.revision AS revision, f.encrypted_path AS encrypted_path, \
                 f.path_hash AS path_hash, f.encrypted_meta AS encrypted_meta, \
                 f.ciphertext_bytes AS ciphertext_bytes, \
                 COALESCE(v.chunks_json, '[]') AS chunks_json, f.updated_at AS updated_at \
                 FROM files f LEFT JOIN file_versions v ON v.version_id = f.current_version_id \
                 WHERE f.deleted_at IS NULL \
                 ORDER BY f.file_id ASC LIMIT ?",
                vec![sv_i(limit + 1)],
            )?
        };
        let mut byte_budget: i64 = 4 * 1024 * 1024;
        let mut taken = 0usize;
        for r in &rows {
            if taken >= limit as usize {
                break;
            }
            let size =
                (r.encrypted_path.len() + r.encrypted_meta.len() + r.chunks_json.len()) as i64;
            if taken > 0 && size > byte_budget {
                break;
            }
            byte_budget -= size;
            taken += 1;
        }
        let has_more = rows.len() > taken;
        let files: Vec<SnapshotItem> = rows
            .into_iter()
            .take(taken)
            .map(|r| SnapshotItem {
                file_id: r.file_id,
                version_id: r.version_id,
                revision: r.revision,
                encrypted_path: r.encrypted_path,
                path_hash: r.path_hash,
                encrypted_meta: r.encrypted_meta,
                ciphertext_bytes: r.ciphertext_bytes,
                chunks: parse_chunks(&r.chunks_json),
                updated_at: r.updated_at,
            })
            .collect();
        let next_after_file_id = if has_more {
            files.last().map(|f| f.file_id.clone())
        } else {
            None
        };
        let payload = SnapshotResponse {
            snapshot_cursor,
            has_more,
            next_after_file_id,
            files,
        };
        Ok(json_response(&serde_json::to_value(&payload)?, 200))
    }
}
