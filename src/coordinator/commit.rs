use super::*;

pub(super) async fn parse_json_body<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
) -> ApiResult<T> {
    parse_json_body_limited(req, 64 * 1024).await
}

pub(super) async fn parse_json_body_limited<T: for<'de> Deserialize<'de>>(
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
pub(super) fn existing_blob_hashes(sql: &SqlStorage, hashes: &[String]) -> Result<HashSet<String>> {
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

pub(super) fn parse_query(req: &Request) -> HashMap<String, String> {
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

pub(super) fn chunk_counts(chunks: &[String]) -> HashMap<&str, i64> {
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for h in chunks {
        *counts.entry(h.as_str()).or_insert(0) += 1;
    }
    counts
}

pub(super) fn release_chunks(sql: &SqlStorage, chunks: &[String], now: i64) -> Result<()> {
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

pub(super) fn acquire_chunks(sql: &SqlStorage, chunks: &[String]) -> Result<()> {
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

pub(super) fn commit_tx(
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
                let chunks_json = serde_json::to_string(&chunks)?;

                // Acquire new chunk references first.
                acquire_chunks(sql, &chunks).map_err(map_sql)?;

                // Coalesce high frequency updates from the same device within 5 minutes.
                if let Some(f) = &existing {
                    if let Some(old) = sql_one::<VersionRow>(
                        sql,
                        &format!(
                            "SELECT {VERSION_COLUMNS} FROM file_versions WHERE version_id = ?"
                        ),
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

pub(super) fn restore_tx(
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
        &format!(
            "SELECT {VERSION_COLUMNS} FROM file_versions WHERE version_id = ? AND file_id = ?"
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    pub(super) fn parse_chunks_tolerates_garbage() {
        assert_eq!(parse_chunks("[\"a\",\"b\"]"), vec!["a", "b"]);
        assert!(parse_chunks("[]").is_empty());
        assert!(parse_chunks("not json").is_empty());
        assert!(parse_chunks("{\"a\":1}").is_empty());
    }

    #[test]
    pub(super) fn chunk_counts_counts_duplicates() {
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
