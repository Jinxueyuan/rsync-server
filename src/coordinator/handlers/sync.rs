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
            vault_deleted_at: Option<i64>,
            vault_id: Option<String>,
        }
        let row = db
            .prepare(
                "SELECT s.revoked_at AS revoked_at, s.expires_at AS expires_at, \
                 v.deleted_at AS vault_deleted_at, v.id AS vault_id \
                 FROM sessions s LEFT JOIN vaults v ON v.id = ?2 WHERE s.id = ?1",
            )
            .bind(&[js(&claims.sid), js(vault_id)])?
            .first::<LiveRow>(None)
            .await?;
        match row {
            Some(r)
                if r.revoked_at.is_none()
                    && r.expires_at > now_ms()
                    && r.vault_id.is_some()
                    && r.vault_deleted_at.is_none() => {}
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
        // Byte-bounded page: a limit-count page of large snapshots could
        // otherwise reach hundreds of MB in one response.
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
                chunks: parse_chunks(&r.chunks_json),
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
}
