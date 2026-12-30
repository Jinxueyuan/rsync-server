-- Global metadata and dashboard database (Cloudflare D1)

CREATE TABLE IF NOT EXISTS users (
  id              TEXT PRIMARY KEY,
  email           TEXT NOT NULL UNIQUE,
  password_hash   TEXT NOT NULL,
  quota_bytes     INTEGER NOT NULL DEFAULT 10737418240,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  id                  TEXT PRIMARY KEY,
  user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id           TEXT NOT NULL,
  device_name         TEXT NOT NULL,
  platform            TEXT NOT NULL CHECK (platform IN ('android', 'windows', 'web')),
  refresh_token_hash  TEXT NOT NULL UNIQUE,
  expires_at          INTEGER NOT NULL,
  last_active_at      INTEGER NOT NULL,
  revoked_at          INTEGER,
  created_at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- Hashes of rotated refresh tokens to detect replay and revoke the session.
CREATE TABLE IF NOT EXISTS refresh_token_history (
  token_hash  TEXT PRIMARY KEY,
  session_id  TEXT NOT NULL,
  rotated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_refresh_history_session ON refresh_token_history(session_id);

CREATE TABLE IF NOT EXISTS vaults (
  id                  TEXT PRIMARY KEY,
  user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name                TEXT NOT NULL,
  kdf_algorithm       TEXT NOT NULL CHECK (kdf_algorithm = 'argon2id'),
  kdf_salt            TEXT NOT NULL,
  kdf_params_json     TEXT NOT NULL,
  wrapped_vault_key   TEXT NOT NULL,
  wrap_nonce          TEXT NOT NULL,
  key_version         INTEGER NOT NULL DEFAULT 1,
  used_bytes          INTEGER NOT NULL DEFAULT 0,
  current_bytes       INTEGER NOT NULL DEFAULT 0,
  history_bytes       INTEGER NOT NULL DEFAULT 0,
  reclaiming_bytes    INTEGER NOT NULL DEFAULT 0,
  file_count          INTEGER NOT NULL DEFAULT 0,
  version_count       INTEGER NOT NULL DEFAULT 0,
  retention_days      INTEGER NOT NULL DEFAULT 30,
  max_versions        INTEGER NOT NULL DEFAULT 30,
  last_synced_at      INTEGER,
  deleted_at          INTEGER,
  created_at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vaults_user ON vaults(user_id) WHERE deleted_at IS NULL;
