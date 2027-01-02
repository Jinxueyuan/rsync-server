use super::*;

pub(super) fn recompute_stats(sql: &SqlStorage, now: i64, mark_dirty: bool) -> Result<()> {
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
pub(super) fn mark_stats_dirty(sql: &SqlStorage, now: i64) -> Result<()> {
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
    // Generation counter: alarm() only clears dirty when no write landed
    // during its recompute+flush, otherwise the newer blob would be
    // permanently missing from used_bytes.
    let gen = kv_get(sql, "stats_gen")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let _ = kv_set(sql, "stats_gen", &(gen + 1).to_string());
    Ok(())
}

pub(super) fn schedule_stats_flush(sql: &SqlStorage, now: i64) -> i64 {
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
    let due = (now + STATS_FLUSH_DEBOUNCE_MS)
        .min(first + STATS_FLUSH_MAX_WAIT_MS)
        .max(now);
    let _ = kv_set(sql, "stats_due", &due.to_string());
    due
}

pub(super) async fn ensure_alarm_at(state: &State, target_ms: i64) {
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

pub(super) async fn flush_stats_to_d1(env: &Env, vault_id: &str, sql: &SqlStorage) -> Result<()> {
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
         WHERE id = ?8",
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
    // Clear only quota reservations explicitly registered in this DO before
    // this stats flush (H-3), so in-flight uploads keep their reservations.
    #[derive(Deserialize)]
    struct ResIdRow {
        id: String,
    }
    let settled_at = meta.last_synced_at.unwrap_or_else(now_ms);
    let settled_ids: Vec<String> = sql_query::<ResIdRow>(
        sql,
        "SELECT id FROM settled_reservations WHERE created_at <= ? LIMIT 500",
        vec![sv_i(settled_at)],
    )
    .unwrap_or_default()
    .into_iter()
    .map(|r| r.id)
    .collect();
    for chunk in settled_ids.chunks(50) {
        let d1_ph: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
        let d1_binds: Vec<JsValue> = chunk.iter().map(|id| js(id)).collect();
        if db
            .prepare(format!(
                "DELETE FROM quota_reservations WHERE id IN ({})",
                d1_ph.join(",")
            ))
            .bind(&d1_binds)?
            .run()
            .await
            .is_ok()
        {
            let do_ph = vec!["?"; chunk.len()].join(",");
            let do_binds: Vec<SqlStorageValue> = chunk.iter().map(|id| sv_s(id)).collect();
            let _ = sql_exec(
                sql,
                &format!("DELETE FROM settled_reservations WHERE id IN ({do_ph})"),
                do_binds,
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------
