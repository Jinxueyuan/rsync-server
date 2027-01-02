use super::*;

pub(super) async fn parse_json_body<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
) -> ApiResult<T> {
    parse_json_body_limited(req, MAX_DO_BODY_BYTES).await
}

pub(super) async fn parse_json_body_limited<T: for<'de> Deserialize<'de>>(
    req: &mut Request,
    max_bytes: usize,
) -> ApiResult<T> {
    let bytes = read_body_limited(req, max_bytes).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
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
                    "UPDATE blobs SET ref_count = ref_count + ?, orphaned_at = NULL, ever_referenced = 1 \
                     WHERE deleting_at IS NULL AND hash IN ({placeholders})"
                ),
                binds,
            )?;
        }
    }
    Ok(())
}

/// A version row about to be inserted, shared by upsert/delete/restore.
struct NewVersion<'a> {
    version_id: &'a str,
    file_id: &'a str,
    revision: i64,
    encrypted_path: &'a str,
    path_hash: &'a str,
    encrypted_meta: &'a str,
    ciphertext_bytes: i64,
    chunks_json: &'a str,
    device_id: &'a str,
    is_deleted: i64,
    now: i64,
}

impl NewVersion<'_> {
    fn insert(&self, sql: &SqlStorage) -> ApiResult<()> {
        sql_exec(
            sql,
            "INSERT INTO file_versions (version_id, file_id, revision, encrypted_path, path_hash, \
             encrypted_meta, ciphertext_bytes, chunks_json, device_id, is_deleted, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                sv_s(self.version_id),
                sv_s(self.file_id),
                sv_i(self.revision),
                sv_s(self.encrypted_path),
                sv_s(self.path_hash),
                sv_s(self.encrypted_meta),
                sv_i(self.ciphertext_bytes),
                sv_s(self.chunks_json),
                sv_s(self.device_id),
                sv_i(self.is_deleted),
                sv_i(self.now),
            ],
        )?;
        Ok(())
    }

    /// Append the changelog entry (with snapshot columns so tombstones
    /// survive history purge) and return its cursor.
    fn insert_changelog(&self, sql: &SqlStorage, op: &str) -> ApiResult<i64> {
        sql_exec(
            sql,
            "INSERT INTO changelog (file_id, version_id, op, revision, encrypted_path, path_hash, \
             encrypted_meta, ciphertext_bytes, chunks_json, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                sv_s(self.file_id),
                sv_s(self.version_id),
                sv_s(op),
                sv_i(self.revision),
                sv_s(self.encrypted_path),
                sv_s(self.path_hash),
                sv_s(self.encrypted_meta),
                sv_i(self.ciphertext_bytes),
                sv_s(self.chunks_json),
                sv_i(self.now),
            ],
        )?;
        Ok(scalar_i64(sql, "SELECT last_insert_rowid() AS v", vec![])?)
    }
}

fn load_file(sql: &SqlStorage, file_id: &str) -> ApiResult<Option<FileRow>> {
    Ok(sql_one::<FileRow>(
        sql,
        "SELECT file_id, encrypted_path, path_hash, encrypted_meta, current_version_id, \
         revision, ciphertext_bytes FROM files WHERE file_id = ?",
        vec![sv_s(file_id)],
    )?)
}

/// Reject when another active file already owns this path_hash.
fn check_path_conflict(sql: &SqlStorage, path_hash: &str, file_id: &str) -> ApiResult<()> {
    let conflict = sql_one::<FileIdRow>(
        sql,
        "SELECT file_id FROM files WHERE path_hash = ? AND deleted_at IS NULL AND file_id != ?",
        vec![sv_s(path_hash), sv_s(file_id)],
    )?;
    if let Some(c) = conflict {
        return Err(ApiError::path_conflict(
            "path_hash is already used by an active file",
            json!({ "path_hash": path_hash, "conflicting_file_id": c.file_id }),
        ));
    }
    Ok(())
}

struct UpsertFields<'a> {
    encrypted_path: &'a str,
    path_hash: &'a str,
    encrypted_meta: &'a str,
    chunks: Vec<String>,
    ciphertext_bytes: i64,
}

/// Validate an upsert mutation's fields and input bounds. Metadata and chunk
/// lists are stored in DO SQLite and are not counted against the blob quota,
/// so they need explicit caps.
fn validate_upsert(m: &CommitMutation) -> ApiResult<UpsertFields<'_>> {
    let encrypted_path = m
        .encrypted_path
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("encrypted_path is required"))?;
    let path_hash = m
        .path_hash
        .as_deref()
        .ok_or_else(|| ApiError::bad_request("path_hash is required"))?;
    let encrypted_meta = m
        .encrypted_meta
        .as_deref()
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
    if chunks.len() > MAX_CHUNKS_PER_MUTATION {
        return Err(ApiError::bad_request("too many chunks in one mutation"));
    }
    let approx_json_len = chunks.len().saturating_mul(67) + 2;
    if approx_json_len > MAX_CHUNKS_JSON_BYTES {
        return Err(ApiError::bad_request("chunks list too large"));
    }
    // Repeated references to one hash inflate stored metadata without
    // storing data; cap distinct chunks per mutation as well.
    if chunks.iter().collect::<HashSet<_>>().len() > 8192 {
        return Err(ApiError::bad_request(
            "too many distinct chunks in one mutation",
        ));
    }
    if encrypted_path.len() > MAX_ENCRYPTED_PATH_LEN
        || encrypted_meta.len() > MAX_ENCRYPTED_META_LEN
    {
        return Err(ApiError::bad_request("encrypted metadata too large"));
    }
    if ciphertext_bytes > chunks.len() as i64 * MAX_CHUNK_BYTES as i64 {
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
    Ok(UpsertFields {
        encrypted_path,
        path_hash,
        encrypted_meta,
        chunks,
        ciphertext_bytes,
    })
}

/// Batched preload for one commit: files, active path owners, current
/// versions, and existing blob hashes are fetched with a handful of IN
/// queries instead of ~3 queries per mutation. Entries are updated as
/// mutations apply, so sequential mutations on the same file/path observe
/// each other's effects exactly as they would via the database.
struct CommitCache {
    /// file_id -> (row, deleted) ; None = does not exist.
    files: HashMap<String, Option<(FileRow, bool)>>,
    /// path_hash -> owning active file_id.
    path_owners: HashMap<String, String>,
    /// version_id -> row, for coalescing checks.
    versions: HashMap<String, VersionRow>,
    existing_blobs: HashSet<String>,
    blob_sizes: HashMap<String, i64>,
}

impl CommitCache {
    fn preload(sql: &SqlStorage, body: &CommitRequest) -> ApiResult<Self> {
        #[derive(Deserialize)]
        struct FileRowDeleted {
            file_id: String,
            encrypted_path: String,
            path_hash: String,
            encrypted_meta: String,
            current_version_id: String,
            revision: i64,
            ciphertext_bytes: i64,
            deleted_at: Option<i64>,
        }
        let mut files: HashMap<String, Option<(FileRow, bool)>> = HashMap::new();
        let file_ids: Vec<String> = {
            let mut seen = HashSet::new();
            body.mutations
                .iter()
                .map(|m| m.file_id.clone())
                .filter(|id| seen.insert(id.clone()))
                .collect()
        };
        for id in &file_ids {
            files.insert(id.clone(), None);
        }
        for batch in file_ids.chunks(100) {
            let placeholders = vec!["?"; batch.len()].join(",");
            let rows: Vec<FileRowDeleted> = sql_query(
                sql,
                &format!(
                    "SELECT file_id, encrypted_path, path_hash, encrypted_meta, \
                     current_version_id, revision, ciphertext_bytes, deleted_at \
                     FROM files WHERE file_id IN ({placeholders})"
                ),
                batch.iter().map(|id| sv_s(id)).collect(),
            )?;
            for r in rows {
                let deleted = r.deleted_at.is_some();
                files.insert(
                    r.file_id.clone(),
                    Some((
                        FileRow {
                            file_id: r.file_id,
                            encrypted_path: r.encrypted_path,
                            path_hash: r.path_hash,
                            encrypted_meta: r.encrypted_meta,
                            current_version_id: r.current_version_id,
                            revision: r.revision,
                            ciphertext_bytes: r.ciphertext_bytes,
                        },
                        deleted,
                    )),
                );
            }
        }

        let mut path_owners: HashMap<String, String> = HashMap::new();
        let path_hashes: Vec<String> = {
            let mut seen = HashSet::new();
            body.mutations
                .iter()
                .filter_map(|m| m.path_hash.clone())
                .filter(|h| seen.insert(h.clone()))
                .collect()
        };
        #[derive(Deserialize)]
        struct PathOwnerRow {
            path_hash: String,
            file_id: String,
        }
        for batch in path_hashes.chunks(100) {
            let placeholders = vec!["?"; batch.len()].join(",");
            let rows: Vec<PathOwnerRow> = sql_query(
                sql,
                &format!(
                    "SELECT path_hash, file_id FROM files \
                     WHERE deleted_at IS NULL AND path_hash IN ({placeholders})"
                ),
                batch.iter().map(|h| sv_s(h)).collect(),
            )?;
            for r in rows {
                path_owners.insert(r.path_hash, r.file_id);
            }
        }

        let mut versions: HashMap<String, VersionRow> = HashMap::new();
        let version_ids: Vec<String> = files
            .values()
            .filter_map(|entry| entry.as_ref().map(|(f, _)| f.current_version_id.clone()))
            .collect();
        for batch in version_ids.chunks(100) {
            if batch.is_empty() {
                continue;
            }
            let placeholders = vec!["?"; batch.len()].join(",");
            let rows: Vec<VersionRow> = sql_query(
                sql,
                &format!(
                    "SELECT {VERSION_COLUMNS} FROM file_versions \
                     WHERE version_id IN ({placeholders})"
                ),
                batch.iter().map(|id| sv_s(id)).collect(),
            )?;
            for r in rows {
                versions.insert(r.version_id.clone(), r);
            }
        }

        let all_chunks: Vec<String> = {
            let mut seen = HashSet::new();
            body.mutations
                .iter()
                .filter_map(|m| m.chunks.as_ref())
                .flatten()
                .filter(|h| seen.insert((*h).clone()))
                .cloned()
                .collect()
        };
        #[derive(Deserialize)]
        struct BlobSizeRow {
            hash: String,
            size_bytes: i64,
        }
        let mut existing_blobs = HashSet::new();
        let mut blob_sizes = HashMap::new();
        for batch in all_chunks.chunks(100) {
            let placeholders = vec!["?"; batch.len()].join(",");
            let rows: Vec<BlobSizeRow> = sql_query(
                sql,
                &format!(
                    "SELECT hash, size_bytes FROM blobs WHERE deleting_at IS NULL AND hash IN ({placeholders})"
                ),
                batch.iter().map(|h| sv_s(h)).collect(),
            )?;
            for r in rows {
                existing_blobs.insert(r.hash.clone());
                blob_sizes.insert(r.hash, r.size_bytes);
            }
        }

        Ok(Self {
            files,
            path_owners,
            versions,
            existing_blobs,
            blob_sizes,
        })
    }

    fn file(&self, file_id: &str) -> Option<&(FileRow, bool)> {
        self.files.get(file_id).and_then(|entry| entry.as_ref())
    }
}

fn apply_upsert(
    sql: &SqlStorage,
    cache: &mut CommitCache,
    m: &CommitMutation,
    device_id: &str,
    now: i64,
    current_cursor: i64,
) -> ApiResult<(CommitResultItem, i64)> {
    let fields = validate_upsert(m)?;
    let existing = cache.file(&m.file_id).map(|(f, _)| f.clone());
    let current_revision = existing.as_ref().map(|f| f.revision).unwrap_or(0);
    if existing.is_none() && m.base_revision != 0 {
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
    if let Some(owner) = cache.path_owners.get(fields.path_hash) {
        if owner != &m.file_id {
            return Err(ApiError::path_conflict(
                "path_hash is already used by an active file",
                json!({ "path_hash": fields.path_hash, "conflicting_file_id": owner }),
            ));
        }
    }

    // All referenced chunks must have been uploaded.
    let mut seen = HashSet::new();
    let unique: Vec<String> = fields
        .chunks
        .iter()
        .filter(|h| seen.insert((*h).clone()))
        .cloned()
        .collect();
    let missing: Vec<String> = unique
        .into_iter()
        .filter(|h| !cache.existing_blobs.contains(h))
        .collect();
    if !missing.is_empty() {
        return Err(ApiError::missing_blobs(missing));
    }
    let expected_bytes: i64 = fields
        .chunks
        .iter()
        .filter_map(|h| cache.blob_sizes.get(h))
        .sum();
    if fields.ciphertext_bytes != expected_bytes {
        return Err(ApiError::bad_request(
            "ciphertext_bytes does not match sum of chunk sizes",
        ));
    }

    let new_revision = current_revision + 1;
    let version_id = new_id("ver");
    let chunks_json = serde_json::to_string(&fields.chunks)?;

    // Acquire new chunk references first.
    acquire_chunks(sql, &fields.chunks)?;

    // Coalesce high-frequency updates from the same device within 5 minutes:
    // drop the superseded version row and release its chunk references.
    if let Some(f) = &existing {
        if let Some(old) = cache.versions.get(&f.current_version_id).cloned() {
            if old.is_deleted == 0
                && old.device_id == device_id
                && now - old.created_at <= COALESCE_WINDOW_MS
            {
                sql_exec(
                    sql,
                    "DELETE FROM file_versions WHERE version_id = ?",
                    vec![sv_s(&old.version_id)],
                )?;
                release_chunks(sql, &parse_chunks(&old.chunks_json), now)?;
                sql_exec(
                    sql,
                    "UPDATE changelog SET encrypted_path = NULL, path_hash = NULL, \
                     encrypted_meta = NULL, ciphertext_bytes = NULL, chunks_json = NULL \
                     WHERE version_id = ?",
                    vec![sv_s(&old.version_id)],
                )?;
            }
        }
    }

    let version = NewVersion {
        version_id: &version_id,
        file_id: &m.file_id,
        revision: new_revision,
        encrypted_path: fields.encrypted_path,
        path_hash: fields.path_hash,
        encrypted_meta: fields.encrypted_meta,
        ciphertext_bytes: fields.ciphertext_bytes,
        chunks_json: &chunks_json,
        device_id,
        is_deleted: 0,
        now,
    };
    version.insert(sql)?;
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
            sv_s(fields.encrypted_path),
            sv_s(fields.path_hash),
            sv_s(fields.encrypted_meta),
            sv_s(&version_id),
            sv_i(new_revision),
            sv_i(fields.ciphertext_bytes),
            sv_i(now),
        ],
    )?;
    let cursor = version.insert_changelog(sql, "upsert")?;
    // Keep the preload cache consistent for later mutations in this commit.
    if let Some((old_file, was_deleted)) = cache.file(&m.file_id).cloned() {
        if !was_deleted
            && old_file.path_hash != fields.path_hash
            && cache.path_owners.get(&old_file.path_hash) == Some(&m.file_id)
        {
            cache.path_owners.remove(&old_file.path_hash);
        }
    }
    cache
        .path_owners
        .insert(fields.path_hash.to_string(), m.file_id.clone());
    cache.versions.insert(
        version_id.clone(),
        VersionRow {
            version_id: version_id.clone(),
            revision: new_revision,
            encrypted_path: fields.encrypted_path.to_string(),
            path_hash: fields.path_hash.to_string(),
            encrypted_meta: fields.encrypted_meta.to_string(),
            ciphertext_bytes: fields.ciphertext_bytes,
            chunks_json: chunks_json.clone(),
            device_id: device_id.to_string(),
            is_deleted: 0,
            created_at: now,
        },
    );
    cache.files.insert(
        m.file_id.clone(),
        Some((
            FileRow {
                file_id: m.file_id.clone(),
                encrypted_path: fields.encrypted_path.to_string(),
                path_hash: fields.path_hash.to_string(),
                encrypted_meta: fields.encrypted_meta.to_string(),
                current_version_id: version_id.clone(),
                revision: new_revision,
                ciphertext_bytes: fields.ciphertext_bytes,
            },
            false,
        )),
    );
    Ok((
        CommitResultItem {
            file_id: m.file_id.clone(),
            version_id,
            revision: new_revision,
            status: "committed".to_string(),
        },
        cursor,
    ))
}

fn apply_delete(
    sql: &SqlStorage,
    cache: &mut CommitCache,
    m: &CommitMutation,
    device_id: &str,
    now: i64,
    current_cursor: i64,
) -> ApiResult<(CommitResultItem, i64)> {
    let (f, was_deleted) = cache
        .file(&m.file_id)
        .map(|(f, d)| (f.clone(), *d))
        .ok_or_else(|| ApiError::not_found("file not found"))?;
    if was_deleted {
        return Err(ApiError::conflict("file is already deleted"));
    }
    if m.base_revision != f.revision {
        return Err(ApiError::stale_revision(
            f.revision,
            current_cursor,
            m.base_revision,
        ));
    }
    let new_revision = f.revision + 1;
    let version_id = new_id("ver");
    let version = NewVersion {
        version_id: &version_id,
        file_id: &m.file_id,
        revision: new_revision,
        encrypted_path: &f.encrypted_path,
        path_hash: &f.path_hash,
        encrypted_meta: &f.encrypted_meta,
        ciphertext_bytes: f.ciphertext_bytes,
        chunks_json: "[]",
        device_id,
        is_deleted: 1,
        now,
    };
    version.insert(sql)?;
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
    )?;
    let cursor = version.insert_changelog(sql, "delete")?;
    if cache.path_owners.get(&f.path_hash) == Some(&m.file_id) {
        cache.path_owners.remove(&f.path_hash);
    }
    cache.files.insert(
        m.file_id.clone(),
        Some((
            FileRow {
                current_version_id: version_id.clone(),
                revision: new_revision,
                ..f.clone()
            },
            true,
        )),
    );
    Ok((
        CommitResultItem {
            file_id: m.file_id.clone(),
            version_id,
            revision: new_revision,
            status: "deleted".to_string(),
        },
        cursor,
    ))
}

pub(super) fn commit_tx(
    sql: &SqlStorage,
    body: &CommitRequest,
    device_id: &str,
    now: i64,
    results: &mut Vec<CommitResultItem>,
    cursor_cell: Rc<Cell<i64>>,
) -> ApiResult<()> {
    let current_cursor = latest_cursor(sql);
    let mut cache = CommitCache::preload(sql, body)?;
    for m in &body.mutations {
        if !validate_id(&m.file_id, "fil") {
            return Err(ApiError::bad_request("invalid file_id"));
        }
        if m.base_revision < 0 {
            return Err(ApiError::bad_request("base_revision must be >= 0"));
        }
        let (result, cursor) = match m.op.as_str() {
            "upsert" => apply_upsert(sql, &mut cache, m, device_id, now, current_cursor)?,
            "delete" => apply_delete(sql, &mut cache, m, device_id, now, current_cursor)?,
            _ => {
                return Err(ApiError::bad_request(
                    "mutation op must be upsert or delete",
                ));
            }
        };
        cursor_cell.set(cursor);
        results.push(result);
    }
    mark_stats_dirty(sql, now)?;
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
    let current_cursor = latest_cursor(sql);
    let file = load_file(sql, file_id)?.ok_or_else(|| ApiError::not_found("file not found"))?;
    let target = sql_one::<VersionRow>(
        sql,
        &format!(
            "SELECT {VERSION_COLUMNS} FROM file_versions WHERE version_id = ? AND file_id = ?"
        ),
        vec![sv_s(&body.target_version_id), sv_s(file_id)],
    )?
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
    check_path_conflict(sql, &new_path_hash, file_id)?;
    // Refuse to create a current version pointing at GC'd/missing blobs.
    let target_chunks = parse_chunks(&target.chunks_json);
    let unique: Vec<String> = target_chunks
        .iter()
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let existing = existing_blob_hashes(sql, &unique)?;
    let missing: Vec<String> = unique
        .into_iter()
        .filter(|h| !existing.contains(h))
        .collect();
    if !missing.is_empty() {
        return Err(ApiError::missing_blobs(missing));
    }
    acquire_chunks(sql, &target_chunks)?;

    let new_revision = file.revision + 1;
    let new_version_id = new_id("ver");
    let version = NewVersion {
        version_id: &new_version_id,
        file_id,
        revision: new_revision,
        encrypted_path: &new_encrypted_path,
        path_hash: &new_path_hash,
        encrypted_meta: &target.encrypted_meta,
        ciphertext_bytes: target.ciphertext_bytes,
        chunks_json: &target.chunks_json,
        device_id: &body.device_id,
        is_deleted: 0,
        now,
    };
    version.insert(sql)?;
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
    )?;
    let cursor = version.insert_changelog(sql, "restore")?;
    mark_stats_dirty(sql, now)?;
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

    #[test]
    fn validate_upsert_enforces_chunk_and_metadata_caps() {
        let valid_hash = sha256_hex(b"chunk-0");
        let valid_path_hash = sha256_hex(b"docs/test.md");
        let base = CommitMutation {
            op: "upsert".into(),
            file_id: new_id("fil"),
            base_revision: 0,
            encrypted_path: Some(b64u_encode(b"encrypted-path")),
            path_hash: Some(valid_path_hash),
            encrypted_meta: Some(b64u_encode(b"encrypted-meta")),
            ciphertext_bytes: Some(128),
            chunks: Some(vec![valid_hash.clone()]),
        };
        assert!(validate_upsert(&base).is_ok());

        // Exact MAX_CHUNKS_PER_MUTATION boundary is accepted.
        let mut at_cap = CommitMutation {
            op: base.op.clone(),
            file_id: base.file_id.clone(),
            base_revision: base.base_revision,
            encrypted_path: base.encrypted_path.clone(),
            path_hash: base.path_hash.clone(),
            encrypted_meta: base.encrypted_meta.clone(),
            ciphertext_bytes: base.ciphertext_bytes,
            chunks: Some(vec![valid_hash.clone(); MAX_CHUNKS_PER_MUTATION]),
        };
        assert!(validate_upsert(&at_cap).is_ok());

        // Exceeding MAX_CHUNKS_PER_MUTATION (H-2) is rejected with 400.
        at_cap.chunks = Some(vec![valid_hash.clone(); MAX_CHUNKS_PER_MUTATION + 1]);
        let err = validate_upsert(&at_cap).err().unwrap();
        assert_eq!(err.status, 400);

        // Negative ciphertext_bytes or exceeding chunk capacity is rejected.
        let neg = CommitMutation {
            op: base.op.clone(),
            file_id: base.file_id.clone(),
            base_revision: base.base_revision,
            encrypted_path: base.encrypted_path.clone(),
            path_hash: base.path_hash.clone(),
            encrypted_meta: base.encrypted_meta.clone(),
            ciphertext_bytes: Some(-1),
            chunks: Some(vec![valid_hash.clone()]),
        };
        assert_eq!(validate_upsert(&neg).err().unwrap().status, 400);

        let over_cap = CommitMutation {
            op: base.op.clone(),
            file_id: base.file_id.clone(),
            base_revision: base.base_revision,
            encrypted_path: base.encrypted_path.clone(),
            path_hash: base.path_hash.clone(),
            encrypted_meta: base.encrypted_meta.clone(),
            ciphertext_bytes: Some(MAX_CHUNK_BYTES as i64 + 1),
            chunks: Some(vec![valid_hash]),
        };
        assert_eq!(validate_upsert(&over_cap).err().unwrap().status, 400);

        // Oversized encrypted_path / encrypted_meta are rejected.
        let big_path = CommitMutation {
            op: base.op.clone(),
            file_id: base.file_id.clone(),
            base_revision: base.base_revision,
            encrypted_path: Some("a".repeat(MAX_ENCRYPTED_PATH_LEN + 1)),
            path_hash: base.path_hash.clone(),
            encrypted_meta: base.encrypted_meta.clone(),
            ciphertext_bytes: base.ciphertext_bytes,
            chunks: base.chunks.clone(),
        };
        assert_eq!(validate_upsert(&big_path).err().unwrap().status, 400);

        let big_meta = CommitMutation {
            op: base.op.clone(),
            file_id: base.file_id.clone(),
            base_revision: base.base_revision,
            encrypted_path: base.encrypted_path.clone(),
            path_hash: base.path_hash.clone(),
            encrypted_meta: Some("a".repeat(MAX_ENCRYPTED_META_LEN + 1)),
            ciphertext_bytes: base.ciphertext_bytes,
            chunks: base.chunks,
        };
        assert_eq!(validate_upsert(&big_meta).err().unwrap().status, 400);
    }
}
