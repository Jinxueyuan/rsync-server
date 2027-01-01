-- Supporting indexes for vault-scoped quota reservation settlement and
-- time-based pruning of D1 history/token tables.
CREATE INDEX IF NOT EXISTS idx_quota_reservations_vault
  ON quota_reservations(vault_id, created_at);

CREATE INDEX IF NOT EXISTS idx_refresh_history_rotated
  ON refresh_token_history(rotated_at);

CREATE INDEX IF NOT EXISTS idx_email_tokens_expires
  ON email_tokens(expires_at);
