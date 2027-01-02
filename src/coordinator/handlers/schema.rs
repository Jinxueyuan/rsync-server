use super::super::*;

impl SyncCoordinator {
    pub(in crate::coordinator) fn init_schema(sql: &SqlStorage) -> Result<()> {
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
                ever_referenced INTEGER NOT NULL DEFAULT 1,\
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
            "CREATE TABLE IF NOT EXISTS commit_idempotency (\
                idempotency_key TEXT PRIMARY KEY,\
                response_json TEXT NOT NULL,\
                request_hash TEXT,\
                created_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS idx_commit_idempotency_created ON commit_idempotency(created_at)",
            "CREATE INDEX IF NOT EXISTS idx_changelog_version ON changelog(version_id)",
            "CREATE INDEX IF NOT EXISTS idx_changelog_file ON changelog(file_id)",
            "CREATE TABLE IF NOT EXISTS settled_reservations (\
                id TEXT PRIMARY KEY,\
                created_at INTEGER NOT NULL)",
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
            (
                "blobs",
                vec![
                    ("deleting_at", "INTEGER"),
                    ("ever_referenced", "INTEGER NOT NULL DEFAULT 1"),
                ],
            ),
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
            ("commit_idempotency", vec![("request_hash", "TEXT")]),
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

    pub(in crate::coordinator) async fn broadcast_cursor(
        &self,
        cursor: i64,
        exclude_device: Option<&str>,
    ) {
        let msg = format!("{{\"type\":\"cursor_advanced\",\"cursor\":{}}}", cursor);
        let exclude_tag = exclude_device.map(|d| format!("dev:{}", d));
        for ws in self.state.get_websockets() {
            match ws.deserialize_attachment::<HelloState>() {
                Ok(Some(state)) if state.hello => {
                    if state.auth_expires_at > 0 && now_ms() > state.auth_expires_at {
                        let _ = ws.close(Some(4401), Some("socket authentication expired"));
                        continue;
                    }
                }
                // No hello yet (or unreadable attachment): no broadcasts.
                _ => continue,
            }
            if let Some(tag) = &exclude_tag {
                let tags = self.state.get_tags(&ws);
                if tags.iter().any(|t| t == tag) {
                    continue;
                }
            }
            let _ = ws.send_with_str(&msg);
        }
    }

    pub(in crate::coordinator) fn parse_vault_path(path: &str) -> Option<(String, Vec<String>)> {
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
}
