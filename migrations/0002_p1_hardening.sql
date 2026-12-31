-- P1 hardening: vault-name uniqueness, atomic quota reservations, auth rate limits.
-- NOTE: creating the unique index fails if duplicate active vault names already
-- exist for a user; rename duplicates before applying this migration.

CREATE UNIQUE INDEX IF NOT EXISTS idx_vaults_user_name_unique
  ON vaults(user_id, name) WHERE deleted_at IS NULL;

-- Short-lived reservations taken before writing a new blob to R2. They bridge
-- the gap until the Durable Object's debounced stats flush updates
-- vaults.used_bytes, so concurrent uploads cannot overshoot the quota.
CREATE TABLE IF NOT EXISTS quota_reservations (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  vault_id    TEXT NOT NULL,
  hash        TEXT NOT NULL,
  bytes       INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_quota_reservations_user
  ON quota_reservations(user_id, expires_at);

-- Fixed-window counters for login/register rate limiting.
CREATE TABLE IF NOT EXISTS auth_rate_limits (
  key           TEXT PRIMARY KEY,
  window_start  INTEGER NOT NULL,
  count         INTEGER NOT NULL
);
