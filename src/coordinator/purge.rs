use super::*;

impl SyncCoordinator {
    pub(super) async fn auto_prune_if_due(
        &self,
        vault_id: &str,
        sql: &SqlStorage,
        storage: &Storage,
        now: i64,
    ) -> Result<bool> {
        let last = kv_get(sql, "last_retention_check")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if now - last < RETENTION_CHECK_INTERVAL_MS {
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
        let retention_days = policy.retention_days.clamp(1, 3650);
        let cutoff = now.saturating_sub(retention_days.saturating_mul(86_400_000));
        // One query for every file's prunable history: rank non-current
        // versions per file, select those too old or beyond the keep count.
        let selected: Vec<VersionRow> = sql_query(
            sql,
            &format!("SELECT {VERSION_COLUMNS} FROM (\
               SELECT v.*, ROW_NUMBER() OVER (PARTITION BY v.file_id ORDER BY v.revision DESC) AS rn \
               FROM file_versions v JOIN files f ON f.file_id = v.file_id \
               WHERE v.version_id != f.current_version_id AND NOT (f.deleted_at IS NOT NULL AND v.is_deleted = 0 AND v.revision = \
                   (SELECT MAX(revision) FROM file_versions WHERE file_id = v.file_id AND is_deleted = 0))) \
             WHERE created_at < ? OR rn > ?"),
            vec![sv_i(cutoff), sv_i(policy.max_versions.clamp(1, 1000))],
        )?;
        if selected.is_empty() {
            return Ok(false);
        }
        let sql_tx = sql.clone();
        let selected_tx = selected.clone();
        storage.transaction_sync(move || purge_apply(&sql_tx, &selected_tx, &[], false, now))?;
        Ok(true)
    }
}

pub(super) fn validate_purge_request(body: &PurgeRequest) -> ApiResult<()> {
    match body.mode.as_str() {
        "all_history" | "deleted_only" => Ok(()),
        "older_than_days" => {
            if !(1..=36500).contains(&body.days.unwrap_or(0)) {
                return Err(ApiError::bad_request("days must be between 1 and 36500"));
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

pub(super) fn select_purge_versions(
    sql: &SqlStorage,
    body: &PurgeRequest,
    now: i64,
) -> ApiResult<(Vec<VersionRow>, Vec<String>)> {
    match body.mode.as_str() {
        "all_history" => {
            let rows = sql_query::<VersionRow>(
                sql,
                "SELECT v.version_id, v.file_id, v.revision, v.encrypted_path, v.path_hash, \
                 v.encrypted_meta, v.ciphertext_bytes, v.chunks_json, v.device_id, v.is_deleted, \
                 v.created_at FROM file_versions v JOIN files f ON f.file_id = v.file_id \
                 WHERE v.version_id != f.current_version_id AND NOT (f.deleted_at IS NOT NULL AND v.is_deleted = 0 AND v.revision = \
                   (SELECT MAX(revision) FROM file_versions WHERE file_id = v.file_id AND is_deleted = 0))",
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
                 WHERE v.version_id != f.current_version_id AND v.created_at < ? AND NOT (f.deleted_at IS NOT NULL AND v.is_deleted = 0 AND v.revision = \
                   (SELECT MAX(revision) FROM file_versions WHERE file_id = v.file_id AND is_deleted = 0))",
                vec![sv_i(cutoff)],
            )?;
            Ok((rows, vec![]))
        }
        "keep_latest" => {
            let keep = body.keep_count.unwrap_or(0).max(0);
            // Single window-function query instead of N+1 per-file lookups.
            let selected = sql_query::<VersionRow>(
                sql,
                &format!(
                    "SELECT {VERSION_COLUMNS} FROM (\
                       SELECT v.*, ROW_NUMBER() OVER (PARTITION BY v.file_id ORDER BY v.revision DESC) AS rn \
                       FROM file_versions v JOIN files f ON f.file_id = v.file_id \
                       WHERE v.version_id != f.current_version_id AND NOT (f.deleted_at IS NOT NULL AND v.is_deleted = 0 AND v.revision = \
                           (SELECT MAX(revision) FROM file_versions WHERE file_id = v.file_id AND is_deleted = 0))) \
                     WHERE rn > ?"
                ),
                vec![sv_i(keep)],
            )?;
            Ok((selected, vec![]))
        }
        "deleted_only" => {
            #[derive(Deserialize)]
            struct DeletedFileRef {
                file_id: String,
            }
            let deleted_ids: Vec<String> = sql_query::<DeletedFileRef>(
                sql,
                "SELECT file_id FROM files WHERE deleted_at IS NOT NULL",
                vec![],
            )?
            .into_iter()
            .map(|r| r.file_id)
            .collect();
            let selected = sql_query::<VersionRow>(
                sql,
                "SELECT v.version_id, v.revision, v.encrypted_path, v.path_hash, \
                 v.encrypted_meta, v.ciphertext_bytes, v.chunks_json, v.device_id, \
                 v.is_deleted, v.created_at \
                 FROM file_versions v JOIN files f ON f.file_id = v.file_id \
                 WHERE f.deleted_at IS NOT NULL",
                vec![],
            )?;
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
                "SELECT file_id, current_version_id, deleted_at FROM files WHERE file_id = ?",
                vec![sv_s(&file_id)],
            )?;
            let Some(file) = file else {
                return Err(ApiError::not_found("file not found"));
            };
            let versions = sql_query::<VersionRow>(
                sql,
                &format!("SELECT {VERSION_COLUMNS} FROM file_versions WHERE file_id = ?"),
                vec![sv_s(&file_id)],
            )?;
            let protected_deleted_content = if file.deleted_at.is_some() {
                versions
                    .iter()
                    .filter(|v| v.is_deleted == 0)
                    .max_by_key(|v| v.revision)
                    .map(|v| v.version_id.clone())
            } else {
                None
            };
            let selected = versions
                .into_iter()
                .filter(|v| {
                    wanted.contains(&v.version_id)
                        && v.version_id != file.current_version_id
                        && protected_deleted_content.as_deref() != Some(v.version_id.as_str())
                })
                .collect();
            Ok((selected, vec![]))
        }
        _ => Err(ApiError::bad_request("invalid purge mode")),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct FileRef {
    #[allow(dead_code)]
    file_id: String,
    current_version_id: String,
    deleted_at: Option<i64>,
}

pub(super) fn compute_reclaimable(sql: &SqlStorage, versions: &[VersionRow]) -> Result<i64> {
    let mut occurrences: HashMap<String, i64> = HashMap::new();
    for v in versions {
        for h in parse_chunks(&v.chunks_json) {
            *occurrences.entry(h).or_insert(0) += 1;
        }
    }
    let mut total = 0i64;
    let hashes: Vec<String> = occurrences.keys().cloned().collect();
    for batch in hashes.chunks(100) {
        let placeholders = vec!["?"; batch.len()].join(",");
        let rows = sql_query::<BlobRow>(
            sql,
            &format!(
                "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at, ever_referenced \
                 FROM blobs WHERE hash IN ({placeholders})"
            ),
            batch.iter().map(|h| sv_s(h)).collect(),
        )?;
        for blob in rows {
            let occ = occurrences.get(&blob.hash).copied().unwrap_or(0);
            if blob.ref_count - occ <= 0 {
                total += blob.size_bytes;
            }
        }
    }
    Ok(total)
}

pub(super) fn purge_apply(
    sql: &SqlStorage,
    versions: &[VersionRow],
    deleted_file_ids: &[String],
    allow_delete_current: bool,
    now: i64,
) -> Result<()> {
    for v in versions {
        // Delete the version row first with an atomic guard against deleting
        // an active file's current_version_id (unless deleted_only mode).
        // Only release chunk ref_counts and scrub changelog if the row was
        // actually deleted.
        let delete_sql = if allow_delete_current {
            "DELETE FROM file_versions WHERE version_id = ?"
        } else {
            "DELETE FROM file_versions WHERE version_id = ? \
             AND NOT EXISTS (SELECT 1 FROM files WHERE current_version_id = file_versions.version_id)"
        };
        let deleted = sql_exec(sql, delete_sql, vec![sv_s(&v.version_id)])?;
        if deleted.rows_written() == 0 {
            continue;
        }
        let chunks = parse_chunks(&v.chunks_json);
        release_chunks(sql, &chunks, now)?;
        // Scrub the changelog snapshot too: purge must not leave the
        // encrypted path/meta/chunk hashes recoverable via /changes.
        // file_id/op/revision stay so late clients still apply the change.
        sql_exec(
            sql,
            "UPDATE changelog SET encrypted_path = NULL, path_hash = NULL, \
             encrypted_meta = NULL, ciphertext_bytes = NULL, chunks_json = NULL \
             WHERE version_id = ?",
            vec![sv_s(&v.version_id)],
        )?;
    }
    for file_id in deleted_file_ids {
        sql_exec(
            sql,
            "DELETE FROM files WHERE file_id = ? AND deleted_at IS NOT NULL",
            vec![sv_s(file_id)],
        )?;
        sql_exec(
            sql,
            "UPDATE changelog SET encrypted_path = NULL, path_hash = NULL, \
             encrypted_meta = NULL, ciphertext_bytes = NULL, chunks_json = NULL \
             WHERE file_id = ?",
            vec![sv_s(file_id)],
        )?;
    }
    mark_stats_dirty(sql, now)?;
    Ok(())
}
