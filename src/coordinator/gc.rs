use super::*;

impl SyncCoordinator {
    pub(super) async fn run_alarm(&self) -> Result<Response> {
        let storage = self.state.storage();
        let sql = storage.sql();
        let now = now_ms();
        let vault_id = self.cached_vault_id(&sql);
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
                let gen_before = kv_get(&sql, "stats_gen")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(0);
                if let Err(e) = recompute_stats(&sql, now, false) {
                    console_error!("stats recompute failed: {e}");
                }
                if let Err(e) = flush_stats_to_d1(&self.env, &vault_id, &sql).await {
                    console_error!("stats flush failed: {e}");
                    next = Some(now + 2000);
                } else {
                    // Writes that landed during the flush pushed stats_due
                    // forward; only clear dirty if nothing newer is pending.
                    let current_due = kv_get(&sql, "stats_due")?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    let gen_after = kv_get(&sql, "stats_gen")?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    if gen_after != gen_before {
                        // A write landed during recompute/flush and is not
                        // in the flushed numbers; keep dirty and flush again.
                        // schedule_stats_flush may return a past due under
                        // the max-wait clamp, so floor the wakeup.
                        let wake = schedule_stats_flush(&sql, now_ms()).max(now + 1000);
                        next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
                    } else if current_due > due {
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

        // 2. Delete expired download leases and commit idempotency entries.
        if let Err(e) = sql_exec(
            &sql,
            "DELETE FROM download_leases WHERE expires_at <= ?",
            vec![sv_i(now)],
        ) {
            console_error!("download lease cleanup failed: {e}");
        }
        if let Err(e) = sql_exec(
            &sql,
            "DELETE FROM commit_idempotency WHERE created_at <= ?",
            vec![sv_i(now - COMMIT_IDEMPOTENCY_TTL_MS)],
        ) {
            console_error!("commit idempotency cleanup failed: {e}");
        }

        // 3. Physical GC of orphan blobs whose grace period and leases are
        // satisfied. Blobs registered during an upload but never committed
        // (ever_referenced = 0) use PENDING_UPLOAD_GRACE_MS so slow multi-chunk
        // uploads are not reaped prematurely; historical orphans use ORPHAN_GRACE_MS.
        // Claim first (synchronously, before any await): while a blob is claimed,
        // register/missing/lease/commit treat it as gone, so a concurrent commit
        // cannot acquire a blob whose R2 object is about to be deleted. Stale
        // claims (DO evicted mid-delete) can be re-claimed.
        let eligible = sql_query::<BlobRow>(
            &sql,
            "SELECT hash, size_bytes, ref_count, orphaned_at, deleting_at, created_at, ever_referenced FROM blobs \
             WHERE ref_count = 0 AND orphaned_at IS NOT NULL \
             AND ((ever_referenced = 0 AND orphaned_at <= ?) OR (ever_referenced != 0 AND orphaned_at <= ?)) \
             AND (deleting_at IS NULL OR deleting_at <= ?) \
             AND NOT EXISTS (SELECT 1 FROM download_leases l WHERE l.hash = blobs.hash AND l.expires_at > ?) \
             LIMIT ?",
            vec![
                sv_i(now - PENDING_UPLOAD_GRACE_MS),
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
                        if let Err(e) = sql_exec(
                            &sql,
                            "DELETE FROM blobs WHERE hash = ? AND deleting_at = ? AND ref_count = 0",
                            vec![sv_s(&b.hash), sv_i(now)],
                        ) {
                            console_error!("gc blob row delete failed for {}: {e}", b.hash);
                        }
                    }
                    log_event(
                        "gc_reclaimed",
                        json!({
                            "vault_id": vault_id,
                            "blobs": claimed.len(),
                            "bytes": claimed.iter().map(|b| b.size_bytes).sum::<i64>(),
                        }),
                    );
                    let _ = mark_stats_dirty(&sql, now);
                    let due = schedule_stats_flush(&sql, now);
                    next = Some(next.map(|t| t.min(due)).unwrap_or(due));
                }
                Err(e) => {
                    console_error!("R2 batch delete failed: {e}");
                    // Release our claims so a later alarm can retry.
                    for b in &claimed {
                        if let Err(e) = sql_exec(
                            &sql,
                            "UPDATE blobs SET deleting_at = NULL WHERE hash = ? AND deleting_at = ?",
                            vec![sv_s(&b.hash), sv_i(now)],
                        ) {
                            console_error!("gc claim release failed for {}: {e}", b.hash);
                        }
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
            let earliest_eligible = scalar_i64(
                &sql,
                "SELECT COALESCE(MIN(orphaned_at + CASE WHEN ever_referenced = 0 THEN ? ELSE ? END), 0) AS v FROM blobs \
                 WHERE ref_count = 0 AND orphaned_at IS NOT NULL AND deleting_at IS NULL",
                vec![sv_i(PENDING_UPLOAD_GRACE_MS), sv_i(ORPHAN_GRACE_MS)],
            )?;
            if earliest_eligible > 0 {
                let mut wake = earliest_eligible;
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
            let wake = (last + RETENTION_CHECK_INTERVAL_MS).max(now + 60_000);
            next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
        }

        // Changelog retention: drop snapshots older than the window.
        // Clients behind the window get 410 cursor_expired and full-resync.
        if let Err(e) = sql_exec(
            &sql,
            "DELETE FROM changelog WHERE created_at < ? AND cursor < (SELECT COALESCE(MAX(cursor), 0) FROM changelog)",
            vec![sv_i(now - CHANGELOG_RETENTION_MS)],
        ) {
            console_error!("changelog retention cleanup failed: {e}");
        }
        // Drop consumed sync-token ids once the token itself has expired.
        if let Err(e) = sql_exec(
            &sql,
            "DELETE FROM kv WHERE k LIKE 'jti:%' AND CAST(v AS INTEGER) < ?",
            vec![sv_i(now / 1000)],
        ) {
            console_error!("sync-token jti cleanup failed: {e}");
        }

        // Handlers running during this alarm's awaits may have set an
        // earlier wakeup (stats flush, GC) that the final set/delete below
        // would clobber. Re-read current state and merge.
        let dirty_now = scalar_i64(
            &sql,
            "SELECT stats_dirty AS v FROM vault_meta WHERE id = 1",
            vec![],
        )
        .unwrap_or(0);
        if dirty_now != 0 {
            let due = kv_get(&sql, "stats_due")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let wake = if due > now { due } else { now + 1000 };
            next = Some(next.map(|t| t.min(wake)).unwrap_or(wake));
        }
        let earliest_eligible = scalar_i64(
            &sql,
            "SELECT COALESCE(MIN(orphaned_at + CASE WHEN ever_referenced = 0 THEN ? ELSE ? END), 0) AS v FROM blobs \
             WHERE ref_count = 0 AND orphaned_at IS NOT NULL AND deleting_at IS NULL",
            vec![sv_i(PENDING_UPLOAD_GRACE_MS), sv_i(ORPHAN_GRACE_MS)],
        )
        .unwrap_or(0);
        if earliest_eligible > 0 {
            let wake = earliest_eligible.max(now + 1000);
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
}
