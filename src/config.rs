//! Central tuning constants. Values marked env-overridable can be changed
//! via wrangler vars/secrets without a code change; the rest are protocol
//! or safety bounds that clients depend on.

/// Access JWT lifetime.
pub const ACCESS_TTL_SECONDS: i64 = 900;
/// Refresh token / session lifetime (30 days).
pub const REFRESH_TTL_SECONDS: i64 = 30 * 24 * 3600;
/// A rotated-out refresh token presented within this window is treated as a
/// concurrent duplicate refresh (409, no revocation) rather than a replay:
/// the duplicate may only start processing after the winner rotated, in
/// which case it is indistinguishable from an immediate replay. Replays
/// after the window still revoke the session.
pub const REFRESH_REPLAY_GRACE_MS: i64 = 3_000;
/// PBKDF2-HMAC-SHA256 iterations for password hashing, chained in
/// 100,000-iteration rounds (the Workers WebCrypto ceiling). Stored
/// hashes carry their own iteration count, so raising this only
/// affects new hashes.
pub const PBKDF2_ITERATIONS: u32 = 600_000;

/// Default account storage quota (10 GiB).
pub const DEFAULT_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
/// Maximum ciphertext chunk size: 2 MiB plaintext + AEAD overhead.
pub const MAX_CHUNK_BYTES: usize = 2_097_193;
/// Maximum chunks referenced by one commit mutation (8,192 * 2 MiB = 16 GiB).
pub const MAX_CHUNKS_PER_MUTATION: usize = 8_192;
/// Hard cap on serialized chunks_json length per mutation to prevent DO SQLite amplification.
pub const MAX_CHUNKS_JSON_BYTES: usize = 600_000;
/// Bounds on encrypted metadata stored in DO SQLite (not quota-counted).
pub const MAX_ENCRYPTED_PATH_LEN: usize = 8192;
pub const MAX_ENCRYPTED_META_LEN: usize = 65_536;
/// JSON request body caps.
pub const MAX_JSON_BODY_BYTES: usize = 256 * 1024;
pub const MAX_OPTIONAL_BODY_BYTES: usize = 16 * 1024;
pub const MAX_COMMIT_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DO_BODY_BYTES: usize = 64 * 1024;

/// WebSocket clients must re-authenticate after this long.
/// Same-device version coalescing window.
pub const COALESCE_WINDOW_MS: i64 = 300_000;
/// Grace period before a purged/coalesced orphan blob is physically deleted.
pub const ORPHAN_GRACE_MS: i64 = 120_000;
/// Longer grace period for newly uploaded blobs that have never been
/// referenced yet, preventing livelock on slow multi-chunk uploads.
pub const PENDING_UPLOAD_GRACE_MS: i64 = 1_800_000;
/// Retention window for commit idempotency responses.
pub const COMMIT_IDEMPOTENCY_TTL_MS: i64 = 600_000;
/// Maximum access-token age (seconds) for destructive step-up operations.
pub const STEP_UP_MAX_AGE_SECONDS: i64 = 600;
/// Minimum length for ADMIN_TOKEN when configured.
pub const ADMIN_TOKEN_MIN_LEN: usize = 32;
/// Retention window for rotated refresh-token hashes in D1 (60 days, double
/// the 30-day session TTL so replay detection covers the full session life).
pub const REFRESH_HISTORY_RETENTION_MS: i64 = 60 * 86_400_000;
/// Grace period after expiry before pruning consumed/expired email tokens.
pub const EMAIL_TOKEN_CLEANUP_GRACE_MS: i64 = 7 * 86_400_000;
/// Blobs deleted per GC alarm batch.
pub const GC_BATCH_LIMIT: i64 = 100;
/// A GC claim older than this is assumed abandoned (DO evicted mid-delete)
/// and may be re-claimed by a later alarm.
pub const GC_CLAIM_STALE_MS: i64 = 600_000;
/// Stats flush debounce and its maximum starvation bound.
pub const STATS_FLUSH_DEBOUNCE_MS: i64 = 5_000;
pub const STATS_FLUSH_MAX_WAIT_MS: i64 = 30_000;
/// Quota reservation lifetime, bridging the stats-flush delay.
pub const QUOTA_RESERVATION_TTL_MS: i64 = 120_000;
/// Download lease protecting a blob from GC while it streams.
pub const DOWNLOAD_LEASE_TTL_SECONDS: i64 = 180;
/// Retention pruning runs at most this often per vault.
pub const RETENTION_CHECK_INTERVAL_MS: i64 = 3_600_000;
/// Changelog snapshots older than this are dropped; clients whose cursor
/// falls behind the retained window must full-resync (410 cursor_expired).
pub const CHANGELOG_RETENTION_MS: i64 = 180 * 86_400_000;

// Env-overridable defaults (wrangler vars):
/// DEFAULT_RETENTION_DAYS
pub const DEFAULT_RETENTION_DAYS: i64 = 30;
/// DEFAULT_MAX_VERSIONS_PER_FILE
pub const DEFAULT_MAX_VERSIONS_PER_FILE: i64 = 30;
/// SYNC_TOKEN_TTL_SECONDS
pub const DEFAULT_SYNC_TOKEN_TTL_SECONDS: i64 = 120;
/// SOCKET_AUTH_SECONDS
pub const DEFAULT_SOCKET_AUTH_SECONDS: i64 = 900;
