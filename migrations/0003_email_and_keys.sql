-- Email verification / password reset, session security events,
-- recovery key envelope, and key rotation support.
ALTER TABLE users ADD COLUMN email_verified_at INTEGER;
ALTER TABLE sessions ADD COLUMN security_event TEXT;
ALTER TABLE vaults ADD COLUMN recovery_wrapped_key TEXT;
ALTER TABLE vaults ADD COLUMN recovery_wrap_nonce TEXT;

CREATE TABLE email_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    purpose TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_email_tokens_user ON email_tokens(user_id);
