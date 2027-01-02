use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AuthRequest {
    pub email: String,
    pub password: String,
    pub turnstile_token: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RefreshRequest {
    #[serde(default)]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LogoutRequest {
    #[serde(default)]
    pub refresh_token: Option<String>,
}

// ---------------------------------------------------------------------------
// Vault / key envelope
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: i64,
    pub t: i64,
    pub p: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEnvelope {
    pub kdf_algorithm: String,
    pub kdf_salt: String,
    pub kdf_params: KdfParams,
    pub wrapped_vault_key: String,
    pub wrap_nonce: String,
    pub key_version: i64,
    /// VaultKey additionally wrapped with the recovery key, so a lost
    /// passphrase does not mean lost data. Both fields or neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_wrapped_vault_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_wrap_nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateKeyEnvelopeRequest {
    pub expected_key_version: i64,
    pub key_envelope: KeyEnvelope,
    #[serde(default)]
    pub allow_clear_recovery: bool,
}

#[derive(Debug, Deserialize)]
pub struct StepUpRequest {
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyEmailRequest {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct ResendVerificationRequest {
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordRequest {
    pub email: String,
    #[serde(default)]
    pub turnstile_token: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateVaultRequest {
    pub name: String,
    #[serde(default)]
    pub retention_days: Option<i64>,
    #[serde(default)]
    pub max_versions: Option<i64>,
    pub key_envelope: Option<KeyEnvelope>,
}

#[derive(Debug, Deserialize)]
pub struct PatchVaultRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub retention_days: Option<i64>,
    #[serde(default)]
    pub max_versions: Option<i64>,
}

// ---------------------------------------------------------------------------
// Sync protocol
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Serialize)]
pub struct MissingBlobsRequest {
    pub hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct BlobRegisterRequest {
    pub size_bytes: i64,
    #[serde(default)]
    pub reservation_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LeaseRequest {
    /// Protocol field; the authoritative hash is in the URL path.
    #[allow(dead_code)]
    pub hash: String,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CommitMutation {
    pub op: String,
    pub file_id: String,
    pub base_revision: i64,
    #[serde(default)]
    pub encrypted_path: Option<String>,
    #[serde(default)]
    pub path_hash: Option<String>,
    #[serde(default)]
    pub encrypted_meta: Option<String>,
    #[serde(default)]
    pub ciphertext_bytes: Option<i64>,
    #[serde(default)]
    pub chunks: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct CommitRequest {
    pub device_id: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    pub mutations: Vec<CommitMutation>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommitResultItem {
    pub file_id: String,
    pub version_id: String,
    pub revision: i64,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct CommitResponse {
    pub cursor: i64,
    pub results: Vec<CommitResultItem>,
}

#[derive(Debug, Serialize)]
pub struct ChangeItem {
    pub cursor: i64,
    pub op: String,
    pub file_id: String,
    pub version_id: String,
    pub revision: i64,
    pub encrypted_path: Option<String>,
    pub path_hash: Option<String>,
    pub encrypted_meta: Option<String>,
    pub ciphertext_bytes: Option<i64>,
    pub chunks: Option<Vec<String>>,
    pub deleted_at: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct SnapshotItem {
    pub file_id: String,
    pub version_id: String,
    pub revision: i64,
    pub encrypted_path: String,
    pub path_hash: String,
    pub encrypted_meta: String,
    pub ciphertext_bytes: i64,
    pub chunks: Vec<String>,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct SnapshotResponse {
    pub snapshot_cursor: i64,
    pub has_more: bool,
    pub next_after_file_id: Option<String>,
    pub files: Vec<SnapshotItem>,
}

#[derive(Debug, Serialize)]
pub struct ChangesResponse {
    pub latest_cursor: i64,
    pub has_more: bool,
    pub changes: Vec<ChangeItem>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VersionItem {
    pub version_id: String,
    pub revision: i64,
    pub encrypted_path: String,
    pub encrypted_meta: String,
    pub ciphertext_bytes: i64,
    pub device_id: String,
    pub is_deleted: bool,
    pub is_current: bool,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct VersionsResponse {
    pub file_id: String,
    pub current_version_id: String,
    pub has_more: bool,
    pub versions: Vec<VersionItem>,
}

#[derive(Debug, Serialize)]
pub struct DeletedItem {
    pub file_id: String,
    pub last_content_version_id: String,
    pub current_revision: i64,
    pub encrypted_path: String,
    pub encrypted_meta: String,
    pub ciphertext_bytes: i64,
    pub deleted_at: i64,
}

#[derive(Debug, Serialize)]
pub struct DeletedResponse {
    pub has_more: bool,
    pub items: Vec<DeletedItem>,
}

#[derive(Debug, Deserialize)]
pub struct RestoreRequest {
    pub target_version_id: String,
    pub expected_revision: i64,
    #[serde(default)]
    pub override_encrypted_path: Option<String>,
    #[serde(default)]
    pub override_path_hash: Option<String>,
    pub device_id: String,
}

#[derive(Debug, Serialize)]
pub struct RestoreResponse {
    pub file_id: String,
    pub restored_from_version_id: String,
    pub new_version_id: String,
    pub new_revision: i64,
    pub cursor: i64,
}

#[derive(Debug, Deserialize)]
pub struct PurgeRequest {
    pub mode: String,
    #[serde(default)]
    pub days: Option<i64>,
    #[serde(default)]
    pub keep_count: Option<i64>,
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub version_ids: Option<Vec<String>>,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Serialize)]
pub struct PurgeResponse {
    pub dry_run: bool,
    pub deleted_versions: i64,
    pub reclaimable_bytes: i64,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct PurgeStatusResponse {
    pub pending_orphan_blobs: i64,
    pub reclaiming_bytes: i64,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Generic value helpers
// ---------------------------------------------------------------------------
