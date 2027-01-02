use super::super::*;

impl SyncCoordinator {
    pub(in crate::coordinator) async fn handle_versions(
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

    pub(in crate::coordinator) async fn handle_deleted(
        &self,
        req: &Request,
    ) -> ApiResult<Response> {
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
        let before_file_id = params.get("before_file_id").cloned().unwrap_or_default();
        let rows = if let Some(before) = before_deleted_at {
            sql_query::<DeletedRow>(
                &sql,
                &format!(
                    "{base} AND (f.deleted_at < ? OR (f.deleted_at = ? AND f.file_id < ?)) \
                     ORDER BY f.deleted_at DESC, f.file_id DESC LIMIT ?"
                ),
                vec![
                    sv_i(before),
                    sv_i(before),
                    sv_s(&before_file_id),
                    sv_i(limit + 1),
                ],
            )
        } else {
            sql_query::<DeletedRow>(
                &sql,
                &format!("{base} ORDER BY f.deleted_at DESC, f.file_id DESC LIMIT ?"),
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

    pub(in crate::coordinator) async fn handle_restore(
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
        check_session_device(&req, &body.device_id)?;
        match (&body.override_encrypted_path, &body.override_path_hash) {
            (Some(p), Some(h)) => {
                if p.len() > MAX_ENCRYPTED_PATH_LEN {
                    return Err(ApiError::bad_request("override_encrypted_path too large"));
                }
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

    pub(in crate::coordinator) async fn handle_purge(
        &self,
        mut req: Request,
        vault_id: &str,
    ) -> ApiResult<Response> {
        let platform = req
            .headers()
            .get("X-Session-Platform")
            .ok()
            .flatten()
            .unwrap_or_default();
        let body: PurgeRequest = parse_json_body(&mut req).await?;
        validate_purge_request(&body)?;
        if platform == "web" && body.mode == "file_history" {
            return Err(ApiError::forbidden(
                "web sessions cannot purge individual file history",
            ));
        }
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
        // Apply in batches so a huge purge does not hold one long
        // transaction blocking the vault's sync traffic.
        let mut batches: Vec<Vec<VersionRow>> = versions.chunks(500).map(|c| c.to_vec()).collect();
        if batches.is_empty() {
            batches.push(Vec::new());
        }
        let allow_delete_current = body.mode == "deleted_only";
        let last = batches.len() - 1;
        let mut applied_any = false;
        for (i, batch) in batches.into_iter().enumerate() {
            let sql_tx = sql.clone();
            let ids = if i == last {
                deleted_file_ids.clone()
            } else {
                Vec::new()
            };
            match run_tx(&storage, "purge", move || {
                purge_apply(&sql_tx, &batch, &ids, allow_delete_current, now)
                    .map_err(|e| ApiError::internal(e.to_string()))
            }) {
                Ok(()) => applied_any = true,
                Err(e) => {
                    if applied_any {
                        let _ = schedule_stats_flush(&sql, now);
                        let _ = kv_set(&sql, "gc_due", &(now + 1000).to_string());
                        ensure_alarm_at(&self.state, now + 1000).await;
                    }
                    return Err(e);
                }
            }
        }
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

    pub(in crate::coordinator) async fn handle_purge_status(&self) -> ApiResult<Response> {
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
}
