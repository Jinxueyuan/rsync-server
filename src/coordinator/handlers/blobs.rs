use super::super::*;

impl SyncCoordinator {
    pub(in crate::coordinator) async fn handle_missing(
        &self,
        mut req: Request,
    ) -> ApiResult<Response> {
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

    /// Pre-upload GC claim check (H-1): reject uploads while GC holds a
    /// delete claim for this hash so R2 put cannot race with R2 delete.
    pub(in crate::coordinator) async fn handle_blob_prepare_upload(
        &self,
        hash: &str,
    ) -> ApiResult<Response> {
        if !is_sha256_hex(hash) {
            return Err(ApiError::bad_request("invalid sha256 hash"));
        }
        let sql = self.state.storage().sql();
        let existing = sql_one::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, ever_referenced, created_at FROM blobs WHERE hash = ?",
            vec![sv_s(hash)],
        )?;
        if let Some(blob) = existing {
            if blob.deleting_at.is_some() {
                return Err(ApiError::conflict(
                    "blob is being garbage-collected; retry upload",
                ));
            }
        }
        Ok(json_response(&json!({ "ok": true }), 200))
    }

    pub(in crate::coordinator) async fn handle_blob_register(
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
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, ever_referenced, created_at FROM blobs WHERE hash = ?",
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
            if let Some(ref res_id) = body.reservation_id {
                if validate_id(res_id, "res") {
                    let _ = sql_exec(
                        &sql,
                        "INSERT OR IGNORE INTO settled_reservations (id, created_at) VALUES (?, ?)",
                        vec![sv_s(res_id), sv_i(now)],
                    );
                }
            }
            return Ok(json_response(
                &json!({ "hash": hash, "size_bytes": blob.size_bytes, "exists": true }),
                200,
            ));
        }
        sql_exec(
            &sql,
            "INSERT INTO blobs (hash, size_bytes, ref_count, orphaned_at, ever_referenced, created_at) \
             VALUES (?, ?, 0, ?, 0, ?)",
            vec![sv_s(hash), sv_i(body.size_bytes), sv_i(now), sv_i(now)],
        )?;
        if let Some(ref res_id) = body.reservation_id {
            if validate_id(res_id, "res") {
                let _ = sql_exec(
                    &sql,
                    "INSERT OR IGNORE INTO settled_reservations (id, created_at) VALUES (?, ?)",
                    vec![sv_s(res_id), sv_i(now)],
                );
            }
        }
        mark_stats_dirty(&sql, now)?;
        let due = schedule_stats_flush(&sql, now);
        ensure_alarm_at(&self.state, due).await;
        Ok(json_response(
            &json!({ "hash": hash, "size_bytes": body.size_bytes, "exists": false }),
            201,
        ))
    }

    pub(in crate::coordinator) async fn handle_lease(
        &self,
        hash: &str,
        mut req: Request,
    ) -> ApiResult<Response> {
        if !is_sha256_hex(hash) {
            return Err(ApiError::bad_request("invalid sha256 hash"));
        }
        let body: LeaseRequest = parse_json_body(&mut req).await?;
        let ttl = body.ttl_seconds.unwrap_or(180).clamp(1, 3600);
        let now = now_ms();
        let sql = self.state.storage().sql();
        let blob = sql_one::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, ever_referenced, created_at FROM blobs WHERE hash = ?",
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
            // Leases are for referenced blobs, plus pending uploads still
            // inside their grace window. A purged blob whose grace has
            // passed cannot be kept alive by re-leasing its hash from an
            // old changelog snapshot.
            Some(b) if b.ref_count <= 0 => {
                let grace = if b.ever_referenced == 0 {
                    PENDING_UPLOAD_GRACE_MS
                } else {
                    ORPHAN_GRACE_MS
                };
                if b.orphaned_at.map(|t| t <= now - grace).unwrap_or(true) {
                    return Err(ApiError::not_found("ciphertext blob not found"));
                }
            }
            Some(_) => {}
        }
        // One live lease per hash: re-leasing refreshes instead of stacking
        // rows that could keep a blob alive indefinitely.
        sql_exec(
            &sql,
            "DELETE FROM download_leases WHERE hash = ?",
            vec![sv_s(hash)],
        )?;
        sql_exec(
            &sql,
            "INSERT INTO download_leases (hash, expires_at) VALUES (?, ?)",
            vec![sv_s(hash), sv_i(now + ttl * 1000)],
        )?;
        Ok(json_response(&json!({ "ok": true }), 200))
    }

    /// Close every websocket belonging to a revoked/logged-out session so
    /// revocation takes effect immediately instead of at socket-auth expiry.
    pub(in crate::coordinator) async fn handle_close_session(
        &self,
        mut req: Request,
    ) -> ApiResult<Response> {
        #[derive(Deserialize)]
        struct Body {
            session_id: String,
        }
        let body: Body = parse_json_body(&mut req).await?;
        let tag = format!("sid:{}", body.session_id);
        let mut closed = 0;
        for ws in self.state.get_websockets_with_tag(&tag) {
            let _ = ws.close(Some(4401), Some("session revoked"));
            closed += 1;
        }
        Ok(json_response(&json!({ "closed": closed }), 200))
    }

    /// Batch version of handle_close_session to avoid O(S * V) RPCs on reset/disable.
    pub(in crate::coordinator) async fn handle_close_sessions(
        &self,
        mut req: Request,
    ) -> ApiResult<Response> {
        #[derive(Deserialize)]
        struct Body {
            session_ids: Vec<String>,
        }
        let body: Body = parse_json_body(&mut req).await?;
        let mut closed = 0;
        for sid in body.session_ids {
            let tag = format!("sid:{sid}");
            for ws in self.state.get_websockets_with_tag(&tag) {
                let _ = ws.close(Some(4401), Some("session revoked"));
                closed += 1;
            }
        }
        Ok(json_response(&json!({ "closed": closed }), 200))
    }

    pub(in crate::coordinator) async fn handle_vault_delete(
        &self,
        vault_id: &str,
    ) -> ApiResult<Response> {
        let now = now_ms();
        for ws in self.state.get_websockets() {
            let _ = ws.close(Some(1000), Some("vault deleted"));
        }
        let storage = self.state.storage();
        let sql = storage.sql();
        let old = now - ORPHAN_GRACE_MS;
        let done = storage.transaction_sync(|| {
            kv_set(&sql, "vault_deleted", "1")?;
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
