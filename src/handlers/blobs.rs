use super::*;

pub(super) async fn blobs_missing(
    mut req: Request,
    env: &Env,
    vault_id: &str,
) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    let body: MissingBlobsRequest = parse_body(&mut req).await?;
    if body.hashes.is_empty() || body.hashes.len() > 200 {
        return Err(ApiError::bad_request(
            "hashes must contain between 1 and 200 items",
        ));
    }
    for h in &body.hashes {
        if !is_sha256_hex(h) {
            return Err(ApiError::bad_request(
                "hashes must be lower-case 64-char sha256 hex",
            ));
        }
    }
    // Forward a reconstructed request to the DO.
    do_internal_json(
        env,
        vault_id,
        Method::Post,
        "/blobs/missing",
        Some(&serde_json::to_value(&body)?),
    )
    .await
}

pub(super) async fn upload_blob(
    mut req: Request,
    env: &Env,
    vault_id: &str,
    hash: &str,
) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    if !is_sha256_hex(hash) {
        return Err(ApiError::bad_request("invalid ciphertextSha256"));
    }
    // Stream-read with a hard byte cap so chunked bodies without
    // Content-Length cannot OOM the Worker isolate.
    let bytes = read_body_limited(&mut req, MAX_CHUNK_BYTES).await?;
    // The URL hash is the content address: never store bytes that do not
    // hash to it, and never let an existing (possibly poisoned) object
    // short-circuit a correct upload.
    if bytes.len() < 41 || bytes[0] != 0x01 {
        return Err(ApiError::bad_request(
            "ciphertext chunk must be [version=0x01 | nonce(24B) | ciphertext | tag(16B)]",
        ));
    }
    if sha256_hex(&bytes) != hash {
        return Err(ApiError::bad_request(
            "blob content does not match its sha256 hash",
        ));
    }
    let size_bytes = bytes.len() as i64;
    let bucket = env
        .bucket("BLOBS")
        .map_err(|e| ApiError::internal(format!("R2 binding error: {e}")))?;
    let key = format!("vaults/{}/{}", vault_id, hash);

    if let Some(existing) = bucket.head(&key).await? {
        let size = existing.size() as i64;
        // Only skip the quota reservation when the DO already has this blob
        // registered (and therefore counted). An unregistered R2 object
        // (put succeeded, register failed earlier) must go through the
        // reservation path below instead of becoming free storage.
        let registered = if size == size_bytes {
            let mut resp = do_internal_json(
                env,
                vault_id,
                Method::Post,
                "/blobs/missing",
                Some(&json!({ "hashes": [hash] })),
            )
            .await?;
            if resp.status_code() < 400 {
                let body = resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
                body.get("missing")
                    .and_then(|m| m.as_array())
                    .map(|m| m.is_empty())
                    .unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        };
        if size == size_bytes && registered {
            let resp = do_internal_json(
                env,
                vault_id,
                Method::Post,
                &format!("/blobs/{}/register", hash),
                Some(&json!({ "size_bytes": size })),
            )
            .await?;
            let resp = resp;
            if resp.status_code() >= 400 {
                return Ok(resp);
            }
            return Ok(json_response(
                &json!({ "hash": hash, "size_bytes": size }),
                200,
            ));
        }
        // Existing object has the wrong size for this hash: fall through
        // and overwrite it with the verified bytes.
    }

    // Enforce account-wide quota atomically before writing to R2. The
    // reservation bridges the DO stats-flush delay: vaults.used_bytes alone
    // is stale for seconds, which concurrent uploads could overshoot.
    // Reservations expire after 120s, by which time the flush (5s debounce)
    // has folded the blob into used_bytes.
    let db = env.d1("DB").map_err(db_err)?;
    let reservation_id = new_id("res");
    let now = now();
    let _ = db
        .prepare("DELETE FROM quota_reservations WHERE user_id = ?1 AND expires_at <= ?2")
        .bind(&[js(&auth.user_id), ji(now)])
        .map_err(db_err)?
        .run()
        .await;
    let reserved = db_run(&db, "INSERT INTO quota_reservations (id, user_id, vault_id, hash, bytes, expires_at, created_at) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE (SELECT COALESCE(SUM(used_bytes), 0) FROM vaults \
                    WHERE user_id = ?2) \
                 + (SELECT COALESCE(SUM(bytes), 0) FROM quota_reservations \
                    WHERE user_id = ?2 AND expires_at > ?7) \
                 + ?5 <= ?8", &[
            js(&reservation_id),
            js(&auth.user_id),
            js(vault_id),
            js(hash),
            ji(size_bytes),
            ji(now + QUOTA_RESERVATION_TTL_MS),
            ji(now),
            ji(auth.quota_bytes),
        ]).await?;
    let reserved_ok = reserved
        .meta()
        .ok()
        .flatten()
        .and_then(|m| m.changes)
        .unwrap_or(0)
        > 0;
    if !reserved_ok {
        let used_row = db_first::<UsedRow>(
            &db,
            "SELECT COALESCE(SUM(used_bytes), 0) AS used FROM vaults WHERE user_id = ?1",
            &[js(&auth.user_id)],
        )
        .await?;
        log_event("quota_exceeded", json!({ "vault_id": vault_id }));
        return Err(ApiError::quota_exceeded(
            auth.quota_bytes,
            used_row.map(|r| r.used).unwrap_or(0),
        ));
    }

    // Fail fast before writing to R2 if GC currently holds a delete claim
    // for this hash, preventing put-vs-delete data loss (H-1).
    let prep_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/prepare-upload", hash),
        None,
    )
    .await?;
    if prep_resp.status_code() >= 400 {
        let _ = db
            .prepare("DELETE FROM quota_reservations WHERE id = ?1")
            .bind(&[js(&reservation_id)])
            .map_err(db_err)?
            .run()
            .await;
        return Ok(prep_resp);
    }

    let http_meta = HttpMetadata {
        content_type: Some("application/octet-stream".to_string()),
        ..Default::default()
    };
    if let Err(e) = bucket
        .put(&key, bytes)
        .http_metadata(http_meta)
        .execute()
        .await
    {
        let _ = db
            .prepare("DELETE FROM quota_reservations WHERE id = ?1")
            .bind(&[js(&reservation_id)])
            .map_err(db_err)?
            .run()
            .await;
        return Err(ApiError::internal(format!("R2 put failed: {e}")));
    }

    let mut reg_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/register", hash),
        Some(&json!({ "size_bytes": size_bytes, "reservation_id": reservation_id })),
    )
    .await?;
    if reg_resp.status_code() >= 400 {
        // Keep the reservation until it expires so repeated register
        // failures cannot accumulate uncounted R2 objects for free.
        return Ok(reg_resp);
    }
    let reg_body = reg_resp.json::<Value>().await.unwrap_or_else(|_| json!({}));
    let existed = reg_body
        .get("exists")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(json_response(
        &json!({ "hash": hash, "size_bytes": size_bytes }),
        if existed { 200 } else { 201 },
    ))
}

#[derive(Debug, Deserialize)]
pub(super) struct UsedRow {
    used: i64,
}

pub(super) async fn download_blob(
    req: Request,
    env: &Env,
    vault_id: &str,
    hash: &str,
) -> ApiResult<Response> {
    let (auth, _vault) = authenticate_vault(&req, env, vault_id).await?;
    auth.require_native()?;
    if !is_sha256_hex(hash) {
        return Err(ApiError::bad_request("invalid ciphertextSha256"));
    }
    // Register a 180-second download lease in the DO to protect against concurrent GC.
    let lease_resp = do_internal_json(
        env,
        vault_id,
        Method::Post,
        &format!("/blobs/{}/lease", hash),
        Some(&json!({ "hash": hash, "ttl_seconds": DOWNLOAD_LEASE_TTL_SECONDS })),
    )
    .await?;
    if lease_resp.status_code() >= 400 {
        return Ok(lease_resp);
    }
    let bucket = env
        .bucket("BLOBS")
        .map_err(|e| ApiError::internal(format!("R2 binding error: {e}")))?;
    let key = format!("vaults/{}/{}", vault_id, hash);
    let obj = bucket
        .get(&key)
        .execute()
        .await
        .map_err(|e| ApiError::internal(format!("R2 get failed: {e}")))?;
    let Some(obj) = obj else {
        return Err(ApiError::not_found("ciphertext blob not found"));
    };
    let size = obj.size();
    let body = obj
        .body()
        .ok_or_else(|| ApiError::not_found("ciphertext blob body missing"))?;
    let stream = body
        .stream()
        .map_err(|e| ApiError::internal(format!("R2 stream error: {e}")))?;
    let mut resp = Response::from_stream(stream)
        .map_err(|e| ApiError::internal(format!("stream response error: {e}")))?;
    resp = resp.with_status(200);
    let headers = resp.headers_mut();
    let _ = headers.set("Content-Type", "application/octet-stream");
    let _ = headers.set("Cache-Control", "private, immutable, max-age=31536000");
    let _ = headers.set("Content-Length", &size.to_string());
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Router entry
// ---------------------------------------------------------------------------
