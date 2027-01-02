#!/usr/bin/env python3
"""End-to-end API + WebSocket smoke test against a local wrangler dev server.

Run with:
    uv run --no-project --with websockets python scripts/integration_test.py
"""
import asyncio
import base64
import hashlib
import json
import os
import random
import string
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RSYNC_BASE_URL", "http://127.0.0.1:8787").rstrip("/")
API = BASE + "/api/v1"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid() -> str:
    ts = int(time.time() * 1000)
    out = []
    for i in range(26):
        out.append(ALPHABET[0] if i == 0 else random.choice(ALPHABET))
    # Valid Crockford base32 ULID-shaped identifier (server validates shape only).
    return "".join(out)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def request(method, path, body=None, token=None, headers=None, raw=None):
    url = API + path
    hdrs = dict(headers or {})
    data = None
    if raw is not None:
        data = raw
        hdrs.setdefault("Content-Type", "application/octet-stream")
    elif body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            status = resp.status
            payload = resp.read()
            ct = resp.headers.get("Content-Type", "")
            parsed = json.loads(payload) if "json" in ct and payload else payload
            return status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as e:
        payload = e.read()
        try:
            parsed = json.loads(payload)
        except Exception:
            parsed = payload
        return e.code, parsed, dict(e.headers)


def expect(cond, message):
    if not cond:
        print("FAIL:", message)
        sys.exit(1)
    print("ok:", message)


def main():
    email = f"user-{int(time.time())}-{random.randint(1000,9999)}@example.com"
    device_id = "dev_" + ulid()
    reg = {
        "email": email,
        "password": "LoginPassword123!",
        "turnstile_token": "dev-bypass",
        "device_id": device_id,
        "device_name": "Integration Test",
        "platform": "windows",
    }
    status, body, _ = request("POST", "/auth/register", reg)
    expect(status == 201 and body["user"]["id"].startswith("usr_"), "register returns 201 with usr_ id")
    access = body["access_token"]
    refresh = body["refresh_token"]
    session_id = body["session_id"]
    expect(access and refresh and refresh.startswith("rt_"), "register returns access and refresh tokens")

    status, body, _ = request("POST", "/auth/login", {**reg, "password": "wrong-password-123"})
    expect(status == 401 and body["error"]["code"] == "unauthorized", "wrong password rejected with unauthorized")

    status, body, _ = request("POST", "/auth/login", {**reg, "device_name": "Second Device"})
    expect(status == 200, "login succeeds")
    access2, refresh2 = body["access_token"], body["refresh_token"]

    # Refresh rotation: old token fails and revokes the whole session.
    status, body, _ = request("POST", "/auth/refresh", {"refresh_token": refresh2})
    expect(status == 200 and body["refresh_token"] != refresh2, "refresh rotates refresh token")
    refresh2_new = body["refresh_token"]
    access2 = body["access_token"]
    # Wait out the concurrent-duplicate grace window: a rotated token
    # presented immediately is a 409 duplicate, after the window a replay.
    time.sleep(3.5)
    status, body, _ = request("POST", "/auth/refresh", {"refresh_token": refresh2})
    expect(status == 401 and body["error"]["code"] == "session_revoked", "replayed refresh token revokes session")
    status, body, _ = request("POST", "/auth/refresh", {"refresh_token": refresh2_new})
    expect(status == 401 and body["error"]["code"] == "session_revoked", "revoked session cannot refresh")

    # Concurrent refresh of the same token: exactly one wins, the loser gets
    # a conflict (not a replay revocation), and the winner's token still works.
    status, body, _ = request("POST", "/auth/login", {**reg, "device_name": "Race Device"})
    expect(status == 200, "login for concurrent refresh test")
    race_refresh = body["refresh_token"]
    import threading
    race_results = []
    def race():
        race_results.append(request("POST", "/auth/refresh", {"refresh_token": race_refresh}))
    threads = [threading.Thread(target=race) for _ in range(2)]
    for t in threads: t.start()
    for t in threads: t.join()
    statuses = sorted(r[0] for r in race_results)
    expect(statuses[0] == 200 and statuses[1] in (401, 409),
           f"concurrent refresh has exactly one winner: {statuses}")
    winner = next(r[1] for r in race_results if r[0] == 200)
    status, body, _ = request("POST", "/auth/refresh", {"refresh_token": winner["refresh_token"]})
    expect(status == 200, "winner refresh token still works after race")

    # Sessions list / revoke.
    status, body, _ = request("GET", "/auth/sessions", token=access)
    expect(status == 200 and len(body["sessions"]) >= 1, "sessions listed")
    current_session = next(s for s in body["sessions"] if s["is_current"])
    expect(current_session["id"] == session_id, "current session marked correctly")

    # Dashboard + vault creation.
    status, body, headers = request("GET", "/dashboard/vaults", token=access)
    expect(status == 200 and body["quota_bytes"] == 10737418240, "dashboard empty ok")
    etag = headers.get("ETag") or headers.get("etag")
    expect(bool(etag), "dashboard returns ETag")
    status, body, _ = request("GET", "/dashboard/vaults", token=access,
                              headers={"If-None-Match": etag})
    expect(status == 304, "dashboard If-None-Match returns 304")

    envelope = {
        "kdf_algorithm": "argon2id",
        "kdf_salt": b64u(os.urandom(32)),
        "kdf_params": {"m_kib": 65536, "t": 3, "p": 1},
        "wrapped_vault_key": b64u(os.urandom(48)),
        "wrap_nonce": b64u(os.urandom(24)),
        "key_version": 1,
    }
    status, vault, _ = request("POST", "/vaults", {"name": "Test Vault", "key_envelope": envelope}, token=access)
    expect(status == 201 and vault["id"].startswith("vlt_"), "vault created")
    vid = vault["id"]

    status, body, _ = request("POST", "/vaults", {"name": "Test Vault", "key_envelope": envelope}, token=access)
    expect(status == 409 and body["error"]["code"] == "name_conflict", "duplicate vault name rejected 409")
    bad_envelope = {**envelope, "kdf_params": {"m_kib": 10**12, "t": 3, "p": 1}}
    status, body, _ = request("POST", "/vaults", {"name": "Bad KDF", "key_envelope": bad_envelope}, token=access)
    expect(status == 400, "oversized argon2 params rejected")

    status, body, _ = request("GET", f"/vaults/{vid}/key-envelope", token=access)
    expect(status == 200 and body["key_envelope"]["kdf_salt"] == envelope["kdf_salt"], "key envelope retrieved")

    # Key rotation: PUT envelope v2 (with recovery envelope) via CAS.
    rotated = {**envelope, "key_version": 2,
               "wrapped_vault_key": b64u(os.urandom(48)),
               "recovery_wrapped_vault_key": b64u(os.urandom(48)),
               "recovery_wrap_nonce": b64u(os.urandom(24))}
    status, body, _ = request("PUT", f"/vaults/{vid}/key-envelope",
        {"expected_key_version": 1, "key_envelope": rotated}, token=access)
    expect(status == 200 and body["key_envelope"]["key_version"] == 2
           and body["key_envelope"]["recovery_wrapped_vault_key"] == rotated["recovery_wrapped_vault_key"],
           "key envelope rotation 1->2")
    status, body, _ = request("PUT", f"/vaults/{vid}/key-envelope",
        {"expected_key_version": 1, "key_envelope": rotated}, token=access)
    expect(status == 409, "key envelope rotation CAS mismatch 409")
    status, body, _ = request("GET", f"/vaults/{vid}/key-envelope", token=access)
    expect(status == 200 and body["key_envelope"]["key_version"] == 2
           and "recovery_wrap_nonce" in body["key_envelope"],
           "rotated envelope with recovery fields retrieved")

    # Regression (M-2): refreshed access tokens carry no step_up_at and must be
    # rejected with 403 step_up_required on destructive/key-rotation endpoints;
    # /auth/step-up re-verifies password, and clearing an existing recovery
    # envelope requires explicit allow_clear_recovery=True.
    step_dev = "dev_" + ulid()
    status, step_login, _ = request("POST", "/auth/login", {**reg, "device_id": step_dev, "device_name": "StepUp Device"})
    expect(status == 200, "login for step-up regression test")
    status, step_refreshed, _ = request("POST", "/auth/refresh", {"refresh_token": step_login["refresh_token"]})
    expect(status == 200, "refresh for step-up regression test")
    no_step_access = step_refreshed["access_token"]

    v3_without_recovery = {**envelope, "key_version": 3, "wrapped_vault_key": b64u(os.urandom(48))}
    status, body, _ = request("PUT", f"/vaults/{vid}/key-envelope",
        {"expected_key_version": 2, "key_envelope": v3_without_recovery}, token=no_step_access)
    expect(status == 403 and body["error"]["code"] == "step_up_required",
           "refreshed token rejected on key-envelope rotation without step-up")
    status, body, _ = request("POST", f"/vaults/{vid}/history/purge",
        {"mode": "all_history", "dry_run": True}, token=no_step_access)
    expect(status == 403 and body["error"]["code"] == "step_up_required",
           "refreshed token rejected on history/purge without step-up")
    status, body, _ = request("DELETE", f"/vaults/{vid}", token=no_step_access)
    expect(status == 403 and body["error"]["code"] == "step_up_required",
           "refreshed token rejected on vault delete without step-up")

    status, body, _ = request("POST", "/auth/step-up", {"password": "wrong-password-123"}, token=no_step_access)
    expect(status == 401, "step-up rejects wrong password")
    status, stepped, _ = request("POST", "/auth/step-up", {"password": reg["password"]}, token=no_step_access)
    expect(status == 200 and stepped["access_token"] and stepped["step_up_expires_in"] > 0,
           "step-up mints fresh step-up access token")
    stepped_access = stepped["access_token"]

    status, body, _ = request("PUT", f"/vaults/{vid}/key-envelope",
        {"expected_key_version": 2, "key_envelope": v3_without_recovery}, token=stepped_access)
    expect(status == 400 and body["error"]["code"] == "bad_request",
           "clearing recovery envelope without allow_clear_recovery rejected 400")
    status, body, _ = request("PUT", f"/vaults/{vid}/key-envelope",
        {"expected_key_version": 2, "key_envelope": v3_without_recovery, "allow_clear_recovery": True},
        token=stepped_access)
    expect(status == 200 and body["key_envelope"]["key_version"] == 3
           and body["key_envelope"].get("recovery_wrapped_vault_key") is None,
           "clearing recovery envelope succeeds with allow_clear_recovery=True")
    status, _, _ = request("POST", "/auth/logout", {}, token=stepped_access)
    expect(status == 204, "step-up test session logged out")

    # Email flows without Resend configured: generic responses only.
    status, body, _ = request("POST", "/auth/forgot-password",
        {"email": reg["email"], "turnstile_token": "dev"})
    expect(status == 200 and body["status"] == "ok", "forgot-password generic 200 without email config")
    status, body, _ = request("GET", "/health")
    expect(status == 200 and body["status"] == "ok" and body["db"] == "ok"
           and body["version"], "health endpoint ok")
    status, body, _ = request("GET", "/config")
    expect(status == 200 and body["turnstile_site_key"] is None
           and body["email_verification_enabled"] is False, "public config endpoint")
    status, body, _ = request("POST", "/auth/resend-verification", {"email": reg["email"]})
    expect(status == 200 and body["status"] == "ok", "resend-verification generic 200")
    status, body, _ = request("POST", "/auth/verify-email", {"token": "invalid-token"})
    expect(status == 400, "verify-email invalid token 400")

    status, body, _ = request("PATCH", f"/vaults/{vid}", {"name": "Renamed", "retention_days": 7, "max_versions": 5}, token=access)
    expect(status == 200 and body["retention_days"] == 7 and body["max_versions"] == 5, "vault patched")

    status, tok, _ = request("POST", f"/vaults/{vid}/sync-token", {}, token=access)
    expect(status == 200 and tok["sync_token"] and "/ws" in tok["ws_url"], "sync token issued")

    # Blob upload / download / missing.
    blob = b"\x01" + os.urandom(199)
    blob_hash = sha256_hex(blob)
    status, body, _ = request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [blob_hash]}, token=access)
    expect(status == 200 and body["missing"] == [blob_hash], "missing blob reported")
    status, body, _ = request("PUT", f"/vaults/{vid}/blobs/{blob_hash}", token=access, raw=blob)
    expect(status == 201 and body["hash"] == blob_hash and body["size_bytes"] == len(blob), "blob uploaded 201")
    status, body, _ = request("PUT", f"/vaults/{vid}/blobs/{blob_hash}", token=access, raw=blob)
    expect(status == 200, "duplicate blob upload idempotent 200")
    status, body, _ = request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [blob_hash]}, token=access)
    expect(status == 200 and body["missing"] == [], "blob no longer missing")
    wrong_hash = sha256_hex(b"some other content")
    status, body, _ = request("PUT", f"/vaults/{vid}/blobs/{wrong_hash}", token=access, raw=blob)
    expect(status == 400, "blob content/hash mismatch rejected")
    status, body, _ = request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [wrong_hash]}, token=access)
    expect(status == 200 and body["missing"] == [wrong_hash], "mismatched blob was not stored")

    status, downloaded, headers = request("GET", f"/vaults/{vid}/blobs/{blob_hash}", token=access)
    expect(status == 200 and downloaded == blob and "immutable" in headers.get("Cache-Control", ""), "blob downloaded with cache header")

    file_id = "fil_" + ulid()
    enc_path = b64u(b"encrypted-path")
    path_hash = sha256_hex(b"docs/readme.md")
    enc_meta = b64u(b"encrypted-meta")
    mutation = {
        "op": "upsert",
        "file_id": file_id,
        "base_revision": 0,
        "encrypted_path": enc_path,
        "path_hash": path_hash,
        "encrypted_meta": enc_meta,
        "ciphertext_bytes": len(blob),
        "chunks": [blob_hash],
    }

    # Commit referencing a missing blob -> 409 missing_blobs.
    missing_hash = sha256_hex(b"not-uploaded")
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {
        "device_id": device_id,
        "mutations": [{**mutation, "file_id": "fil_" + ulid(), "chunks": [missing_hash]}],
    }, token=access)
    expect(status == 409 and body["error"]["code"] == "missing_blobs" and body["error"]["details"]["missing"] == [missing_hash], "commit rejects missing blobs")

    # Regression (H-2): commit exceeding MAX_CHUNKS_PER_MUTATION (8192) is rejected.
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {
        "device_id": device_id,
        "mutations": [{
            **mutation,
            "file_id": "fil_" + ulid(),
            "path_hash": sha256_hex(b"docs/too-many-chunks.md"),
            "ciphertext_bytes": len(blob) * 8193,
            "chunks": [blob_hash] * 8193,
        }],
    }, token=access)
    expect(status == 400 and body["error"]["code"] == "bad_request",
           "commit exceeding 8192 chunks rejected with 400")

    # Regression (L-3): ciphertext_bytes must match exact sum of referenced blob sizes.
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {
        "device_id": device_id,
        "mutations": [{
            **mutation,
            "file_id": "fil_" + ulid(),
            "path_hash": sha256_hex(b"docs/bad-size-1.md"),
            "ciphertext_bytes": len(blob) + 1,
            "chunks": [blob_hash],
        }],
    }, token=access)
    expect(status == 400 and body["error"]["code"] == "bad_request",
           "commit with mismatched ciphertext_bytes rejected with 400")
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {
        "device_id": device_id,
        "mutations": [{
            **mutation,
            "file_id": "fil_" + ulid(),
            "path_hash": sha256_hex(b"docs/bad-size-dup.md"),
            "ciphertext_bytes": len(blob),
            "chunks": [blob_hash, blob_hash],
        }],
    }, token=access)
    expect(status == 400 and body["error"]["code"] == "bad_request",
           "commit with duplicate chunk size mismatch rejected with 400")

    status, commit, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [mutation]}, token=access)
    expect(status == 200 and commit["results"][0]["revision"] == 1 and commit["cursor"] >= 1, "commit creates revision 1")
    version1 = commit["results"][0]["version_id"]

    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [mutation]}, token=access)
    expect(status == 409 and body["error"]["code"] == "stale_revision" and body["error"]["details"]["current_revision"] == 1, "stale revision detected")

    # Changes log.
    status, changes, _ = request("GET", f"/vaults/{vid}/changes?after_cursor=0&limit=100", token=access)
    expect(status == 200 and len(changes["changes"]) == 1 and changes["changes"][0]["path_hash"] == path_hash, "changes returns upsert")
    cursor = changes["latest_cursor"]

    # Versions + delete + deleted + restore.
    status, versions, _ = request("GET", f"/vaults/{vid}/files/{file_id}/versions", token=access)
    expect(status == 200 and versions["versions"][0]["is_current"] and versions["current_version_id"] == version1, "versions listed")

    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {"op": "delete", "file_id": file_id, "base_revision": 1}
    ]}, token=access)
    expect(status == 200 and body["results"][0]["status"] == "deleted" and body["results"][0]["revision"] == 2, "delete creates tombstone revision 2")

    status, deleted, _ = request("GET", f"/vaults/{vid}/deleted", token=access)
    expect(status == 200 and len(deleted["items"]) == 1 and deleted["items"][0]["last_content_version_id"] == version1, "deleted list returns last content version")

    status, restored, _ = request("POST", f"/vaults/{vid}/files/{file_id}/restore", {
        "target_version_id": version1, "expected_revision": 2, "device_id": device_id
    }, token=access)
    expect(status == 200 and restored["new_revision"] == 3, "restore creates revision 3")

    # Path conflict: delete file, create another active file at same path_hash, then restore -> 409 path_conflict.
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {"op": "delete", "file_id": file_id, "base_revision": 3}
    ]}, token=access)
    expect(status == 200, "delete again for path conflict test")
    other_file = "fil_" + ulid()
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": other_file, "base_revision": 0}
    ]}, token=access)
    expect(status == 200, "created other active file at same path")
    status, body, _ = request("POST", f"/vaults/{vid}/files/{file_id}/restore", {
        "target_version_id": version1, "expected_revision": 4, "device_id": device_id
    }, token=access)
    expect(status == 409 and body["error"]["code"] == "path_conflict", "restore returns path_conflict")
    override_path = b64u(b"encrypted-path-renamed")
    override_hash = sha256_hex(b"docs/readme-2.md")
    status, body, _ = request("POST", f"/vaults/{vid}/files/{file_id}/restore", {
        "target_version_id": version1, "expected_revision": 4,
        "override_encrypted_path": override_path, "override_path_hash": override_hash,
        "device_id": device_id
    }, token=access)
    expect(status == 200 and body["new_revision"] == 5, "restore with override succeeds")

    # Purge dry run / real.
    status, body, _ = request("POST", f"/vaults/{vid}/history/purge", {"mode": "all_history", "dry_run": True}, token=access)
    expect(status == 200 and body["dry_run"] is True and body["deleted_versions"] >= 1, "purge dry_run estimates")
    status, body, _ = request("POST", f"/vaults/{vid}/history/purge", {"mode": "all_history", "dry_run": False}, token=access)
    expect(status == 202 and body["status"] == "gc_scheduled", "purge real returns 202 gc_scheduled")
    status, body, _ = request("GET", f"/vaults/{vid}/history/purge-status", token=access)
    expect(status == 200 and body["status"] in ("idle", "running"), "purge status readable")

    # Regression: purging a deleted file's versions must not erase its
    # delete tombstone from the changelog feed of offline devices.
    gone_file = "fil_" + ulid()
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": gone_file, "base_revision": 0,
         "path_hash": sha256_hex(b"docs/gone.md"), "encrypted_path": b64u(b"encrypted-gone-path")}
    ]}, token=access)
    expect(status == 200, "create file for tombstone purge test")
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {"op": "delete", "file_id": gone_file, "base_revision": 1}
    ]}, token=access)
    expect(status == 200, "delete file for tombstone purge test")
    status, body, _ = request("POST", f"/vaults/{vid}/history/purge", {"mode": "deleted_only", "dry_run": False}, token=access)
    expect(status == 202, "purge deleted_only accepted")
    status, body, _ = request("GET", f"/vaults/{vid}/changes?after_cursor=0&limit=200", token=access)
    tombstones = [c for c in body["changes"] if c["file_id"] == gone_file and c["op"] == "delete"]
    expect(status == 200 and len(tombstones) == 1 and tombstones[0]["revision"] == 2
           and tombstones[0]["deleted_at"] is not None,
           "delete tombstone survives deleted_only purge in changes feed")
    expect(tombstones[0]["encrypted_path"] is None and tombstones[0]["chunks"] is None,
           "purge scrubs changelog snapshot contents")

    # Regression: a client-supplied X-Session-Device-Id header must not
    # override the gateway stamp; claiming another device is 403.
    spoof_device = "dev_" + ulid()
    status, body, _ = request("POST", f"/vaults/{vid}/commits",
        {"device_id": spoof_device, "mutations": [
            {"op": "delete", "file_id": gone_file, "base_revision": 2}]},
        token=access, headers={"X-Session-Device-Id": spoof_device})
    expect(status == 403, "spoofed device header rejected")

    # Batch commit: sequential mutations in one request must observe each
    # other (create + update same file, delete + recreate same path).
    batch_file = "fil_" + ulid()
    batch_path = sha256_hex(b"docs/batch.md")
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": batch_file, "base_revision": 0, "path_hash": batch_path,
         "encrypted_path": b64u(b"encrypted-batch-path")},
        {**mutation, "file_id": batch_file, "base_revision": 1, "path_hash": batch_path,
         "encrypted_path": b64u(b"encrypted-batch-path")},
        {"op": "delete", "file_id": batch_file, "base_revision": 2},
        {**mutation, "file_id": "fil_" + ulid(), "base_revision": 0, "path_hash": batch_path,
         "encrypted_path": b64u(b"encrypted-batch-path")},
    ]}, token=access)
    expect(status == 200 and [r["revision"] for r in body["results"]] == [1, 2, 3, 1],
           "batch commit mutations observe each other")

    # Concurrent upload of the same blob: both succeed (idempotent), then
    # a commit referencing it lands and shows up in changes.
    race_blob = b"\x01" + os.urandom(149)
    race_hash = sha256_hex(race_blob)
    upload_results = []
    upload_barrier = threading.Barrier(2)
    def race_upload():
        upload_barrier.wait()
        upload_results.append(request("PUT", f"/vaults/{vid}/blobs/{race_hash}",
                                      token=access, raw=race_blob))
    threads = [threading.Thread(target=race_upload) for _ in range(2)]
    for t in threads: t.start()
    for t in threads: t.join()
    upload_statuses = sorted(r[0] for r in upload_results)
    expect(all(s in (200, 201) for s in upload_statuses),
           f"concurrent same-blob upload both succeed: {upload_statuses}")
    race_file = "fil_" + ulid()
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": race_file, "base_revision": 0,
         "path_hash": sha256_hex(b"docs/race-upload.md"),
         "encrypted_path": b64u(b"encrypted-race-path"),
         "ciphertext_bytes": len(race_blob), "chunks": [race_hash]}
    ]}, token=access)
    expect(status == 200, "commit referencing concurrently uploaded blob")
    status, body, _ = request("GET", f"/vaults/{vid}/changes?after_cursor=0&limit=200", token=access)
    expect(any(c["file_id"] == race_file for c in body["changes"]),
           "concurrently uploaded blob commit in changes")

    # Concurrent commits racing for the same path at the same
    # base_revision: exactly one wins, the other conflicts.
    commit_results = []
    commit_barrier = threading.Barrier(2)
    race_path = sha256_hex(b"docs/race-commit.md")
    def race_commit():
        commit_barrier.wait()
        commit_results.append(request("POST", f"/vaults/{vid}/commits",
            {"device_id": device_id, "mutations": [
                {**mutation, "file_id": "fil_" + ulid(), "base_revision": 0,
                 "path_hash": race_path,
                 "encrypted_path": b64u(b"encrypted-race-commit-path")}]},
            token=access))
    threads = [threading.Thread(target=race_commit) for _ in range(2)]
    for t in threads: t.start()
    for t in threads: t.join()
    commit_statuses = sorted(r[0] for r in commit_results)
    expect(commit_statuses == [200, 409],
           f"concurrent commit exactly one winner: {commit_statuses}")

    # Commit idempotency_key: replaying the same commit with the same key
    # returns the cached 200 response instead of 409 stale_revision/path_conflict.
    idem_file = "fil_" + ulid()
    idem_key = "idem-" + ulid()
    idem_payload = {
        "device_id": device_id,
        "idempotency_key": idem_key,
        "mutations": [
            {
                **mutation,
                "file_id": idem_file,
                "base_revision": 0,
                "path_hash": sha256_hex(b"docs/idempotent.md"),
                "encrypted_path": b64u(b"encrypted-idempotent-path"),
            }
        ],
    }
    status, idem_first, _ = request("POST", f"/vaults/{vid}/commits", idem_payload, token=access)
    expect(status == 200, "idempotent commit initial request succeeds")
    status, idem_replay, _ = request("POST", f"/vaults/{vid}/commits", idem_payload, token=access)
    expect(
        status == 200
        and idem_replay["cursor"] == idem_first["cursor"]
        and idem_replay["results"] == idem_first["results"],
        "idempotent commit replay returns cached response",
    )
    status, _, _ = request(
        "POST",
        f"/vaults/{vid}/commits",
        {**idem_payload, "idempotency_key": "   "},
        token=access,
    )
    expect(status == 400, "blank idempotency_key rejected with 400")

    # Regression (L-2): reusing an idempotency_key with different mutations returns 409 conflict.
    diff_idem_payload = {
        "device_id": device_id,
        "idempotency_key": idem_key,
        "mutations": [
            {
                **mutation,
                "file_id": idem_file,
                "base_revision": 0,
                "path_hash": sha256_hex(b"docs/idempotent-different.md"),
                "encrypted_path": b64u(b"encrypted-idempotent-different-path"),
            }
        ],
    }
    status, body, _ = request("POST", f"/vaults/{vid}/commits", diff_idem_payload, token=access)
    expect(status == 409 and body["error"]["code"] == "conflict",
           "idempotency_key reused with different mutations rejected 409")

    # Regression (L-2): deleting an already-deleted file returns 409 conflict,
    # and file_history purge preserves the last content version of a deleted file.
    dup_del_file = "fil_" + ulid()
    status, dup_create, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": dup_del_file, "base_revision": 0,
         "path_hash": sha256_hex(b"docs/dup-delete.md"),
         "encrypted_path": b64u(b"encrypted-dup-delete-path")}
    ]}, token=access)
    expect(status == 200, "create file for duplicate-delete and purge-protection test")
    dup_del_v1 = dup_create["results"][0]["version_id"]
    status, _, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {"op": "delete", "file_id": dup_del_file, "base_revision": 1}
    ]}, token=access)
    expect(status == 200, "initial delete succeeds")
    status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {"op": "delete", "file_id": dup_del_file, "base_revision": 2}
    ]}, token=access)
    expect(status == 409 and body["error"]["code"] == "conflict",
           "duplicate delete on already-deleted file rejected 409")

    status, body, _ = request("POST", f"/vaults/{vid}/history/purge", {
        "mode": "file_history", "file_id": dup_del_file, "version_ids": [dup_del_v1], "dry_run": True
    }, token=access)
    expect(status == 200 and body["deleted_versions"] == 0,
           "file_history purge dry_run protects last content version of deleted file")
    status, body, _ = request("POST", f"/vaults/{vid}/history/purge", {
        "mode": "file_history", "file_id": dup_del_file, "version_ids": [dup_del_v1], "dry_run": False
    }, token=access)
    expect(status == 202 and body["deleted_versions"] == 0,
           "file_history purge real protects last content version of deleted file")
    status, deleted_after, _ = request("GET", f"/vaults/{vid}/deleted", token=access)
    expect(status == 200 and any(
        i["file_id"] == dup_del_file and i["last_content_version_id"] == dup_del_v1
        for i in deleted_after["items"]
    ), "deleted file remains restorable after file_history purge")
    status, restored_dup, _ = request("POST", f"/vaults/{vid}/files/{dup_del_file}/restore", {
        "target_version_id": dup_del_v1, "expected_revision": 2, "device_id": device_id
    }, token=access)
    expect(status == 200 and restored_dup["new_revision"] == 3,
           "deleted file restores cleanly after file_history purge protection")

    # Regression (L-2): same-device coalescing within 5 minutes scrubs
    # snapshot columns on the superseded changelog row.
    coal_file = "fil_" + ulid()
    coal_path = sha256_hex(b"docs/coalesce.md")
    status, coal_c1, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": coal_file, "base_revision": 0,
         "path_hash": coal_path, "encrypted_path": b64u(b"encrypted-coalesce-v1")}
    ]}, token=access)
    expect(status == 200, "coalescing v1 commit succeeds")
    coal_v1 = coal_c1["results"][0]["version_id"]
    coal_start_cursor = coal_c1["cursor"] - 1
    status, coal_c2, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": device_id, "mutations": [
        {**mutation, "file_id": coal_file, "base_revision": 1,
         "path_hash": coal_path, "encrypted_path": b64u(b"encrypted-coalesce-v2")}
    ]}, token=access)
    expect(status == 200, "coalescing v2 commit succeeds")
    coal_v2 = coal_c2["results"][0]["version_id"]
    status, coal_changes, _ = request("GET", f"/vaults/{vid}/changes?after_cursor={coal_start_cursor}&limit=50", token=access)
    coal_rows = {c["version_id"]: c for c in coal_changes["changes"] if c["file_id"] == coal_file}
    expect(status == 200 and coal_v1 in coal_rows and coal_v2 in coal_rows,
           "coalesced changelog rows present")
    expect(coal_rows[coal_v1]["encrypted_path"] is None and coal_rows[coal_v1]["chunks"] is None,
           "coalesced v1 changelog snapshot scrubbed")
    expect(coal_rows[coal_v2]["encrypted_path"] is not None and coal_rows[coal_v2]["chunks"] == [blob_hash],
           "coalesced v2 changelog snapshot preserved")

    # Paginated active-file snapshot: covers all active files, excludes
    # deleted tombstones, and hands off cleanly to /changes via snapshot_cursor.
    snap_files = []
    snap_cursor = None
    after_fid = None
    while True:
        q = f"/vaults/{vid}/snapshot?limit=2" + (f"&after_file_id={after_fid}" if after_fid else "")
        status, snap, _ = request("GET", q, token=access)
        expect(status == 200 and "snapshot_cursor" in snap, "snapshot page 200")
        if snap_cursor is None:
            snap_cursor = snap["snapshot_cursor"]
        snap_files.extend(snap["files"])
        if not snap["has_more"]:
            expect(snap["next_after_file_id"] is None, "snapshot last page next_after_file_id is null")
            break
        after_fid = snap["next_after_file_id"]
        expect(after_fid is not None, "snapshot non-final page has next_after_file_id")
    snap_ids = {f["file_id"] for f in snap_files}
    expect(idem_file in snap_ids and race_file in snap_ids, "snapshot contains active files")
    expect(gone_file not in snap_ids, "snapshot excludes deleted files")
    status, tail_changes, _ = request("GET", f"/vaults/{vid}/changes?after_cursor={snap_cursor}&limit=20", token=access)
    expect(status == 200 and tail_changes["changes"] == [], "changes after snapshot_cursor is empty when quiescent")

    # Web dashboard permissions: web session may poll purge-status and run
    # vault-wide history/purge, but is blocked from file_history and /snapshot.
    import http.client
    web_conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=15)
    web_login_body = json.dumps({
        **reg,
        "device_id": "dev_" + ulid(),
        "device_name": "Web Dashboard Test",
        "platform": "web",
    }).encode()
    web_conn.request(
        "POST",
        "/api/v1/auth/login",
        body=web_login_body,
        headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:8787"},
    )
    web_resp = web_conn.getresponse()
    web_resp.read()
    web_cookies = web_resp.headers.get_all("Set-Cookie") or []
    web_conn.close()
    web_access_cookie = next((c for c in web_cookies if c.startswith("access_token=")), None)
    expect(web_resp.status == 200 and web_access_cookie is not None, "web session login for purge permission test")
    web_cookie_hdr = {
        "Cookie": web_access_cookie.split(";")[0],
        "Origin": "http://127.0.0.1:8787",
    }
    status, body, _ = request("GET", f"/vaults/{vid}/history/purge-status", headers=web_cookie_hdr)
    expect(status == 200 and body["status"] in ("idle", "running"), "web session can read history/purge-status")
    status, body, _ = request(
        "POST",
        f"/vaults/{vid}/history/purge",
        {"mode": "all_history", "dry_run": True},
        headers=web_cookie_hdr,
    )
    expect(status == 200 and body["status"] == "dry_run", "web session can run vault-wide history/purge")
    status, _, _ = request(
        "POST",
        f"/vaults/{vid}/history/purge",
        {"mode": "file_history", "file_id": idem_file, "version_ids": ["ver_" + ulid()], "dry_run": True},
        headers=web_cookie_hdr,
    )
    expect(status == 403, "web session blocked from file_history purge")
    status, _, _ = request("GET", f"/vaults/{vid}/snapshot", headers=web_cookie_hdr)
    expect(status == 403, "web session blocked from native-only /snapshot")

    # WebSocket realtime protocol test.
    asyncio.run(ws_test(vid, access, refresh, device_id, mutation, path_hash, other_file, reg))

    # Delete vault.
    status, body, _ = request("DELETE", f"/vaults/{vid}", token=access)
    expect(status == 202, "vault delete accepted 202")
    status, body, _ = request("POST", f"/vaults/{vid}/commits",
        {"device_id": device_id, "mutations": [
            {"op": "delete", "file_id": other_file, "base_revision": 1}]},
        token=access)
    expect(status in (404, 410), "commit after vault delete rejected")

    # Regression (M-5): paginated admin export when ADMIN_TOKEN is configured.
    admin_token = os.environ.get("ADMIN_TOKEN", "")
    if admin_token:
        status, exp_page, _ = request("GET", "/admin/export?limit=1", headers={"X-Admin-Token": admin_token})
        expect(status == 200 and isinstance(exp_page.get("has_more"), bool)
               and "next_after_user_id" in exp_page and isinstance(exp_page.get("users"), list),
               "admin export returns paginated envelope")

    # Logout.
    status, body, _ = request("POST", "/auth/logout", {}, token=access)
    expect(status == 204, "logout 204")
    print("ALL SERVER INTEGRATION TESTS PASSED")


async def ws_test(vid, access, refresh, device_id, mutation, path_hash, other_file, reg):
    import websockets

    status, tok, _ = request("POST", f"/vaults/{vid}/sync-token", {}, token=access)
    expect(status == 200, "ws sync token")
    ws_url = tok["ws_url"].replace("ws://", "ws://", 1)
    if ws_url.startswith("wss://"):
        ws_url = "ws://" + ws_url[len("wss://"):]
    # Force to local test host in case host header differs.
    ws_url = f"ws://127.0.0.1:8787/api/v1/vaults/{vid}/ws"
    try:
        async with websockets.connect(
            ws_url,
            subprotocols=["sync.v1", f"sync.auth.{tok['sync_token']}"],
            additional_headers={"Origin": "http://127.0.0.1:8787"},
        ) as ws:
            expect(ws.subprotocol == "sync.v1", f"ws selected subprotocol {ws.subprotocol}")
            await ws.send(json.dumps({"type": "hello", "requestId": "r1", "clientVersion": "1.0.0", "lastKnownCursor": 0}, separators=(",", ":")))
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            expect(ack["type"] == "hello_ack" and "cursor" in ack and ack["reauthenticateAfterMs"] == 840000, "ws hello_ack")

            await ws.send('{"type":"heartbeat","requestId":"heartbeat"}')
            hb = await asyncio.wait_for(ws.recv(), 5)
            expect(hb == '{"type":"heartbeat_ack","requestId":"heartbeat"}', f"ws heartbeat byte exact ack: {hb!r}")

            # Another commit pushes cursor_advanced.
            new_file = "fil_" + ulid()
            ws_mutation = {
                **mutation,
                "file_id": new_file,
                "base_revision": 0,
                "path_hash": sha256_hex(b"docs/ws-pushed.md"),
                "encrypted_path": b64u(b"encrypted-ws-path"),
            }
            # Second device session: commit device_id must match its session.
            other_device = "dev_" + ulid()
            status, login2, _ = request("POST", "/auth/login", {**reg, "device_id": other_device})
            expect(status == 200, "second device login")
            status, body, _ = request("POST", f"/vaults/{vid}/commits", {"device_id": other_device, "mutations": [
                ws_mutation
            ]}, token=login2["access_token"])
            expect(status == 200, "ws commit from another device")
            pushed = None
            for _ in range(5):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if msg.get("type") == "cursor_advanced":
                    pushed = msg
                    break
            expect(pushed is not None and pushed["cursor"] >= 1, "ws cursor_advanced pushed")

            status, newtok, _ = request("POST", f"/vaults/{vid}/sync-token", {}, token=access)
            await ws.send(json.dumps({"type": "reauthenticate", "requestId": "r2", "token": newtok["sync_token"]}, separators=(",", ":")))
            reauth = None
            for _ in range(5):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if msg.get("type") == "reauthenticated":
                    reauth = msg
                    break
            expect(reauth is not None and reauth["reauthenticateAfterMs"] == 840000, "ws reauthenticated")

            # Sync tokens are single-use at handshake: replaying the first
            # token for a second connection must be rejected.
            reused = False
            try:
                async with websockets.connect(
                    ws_url,
                    subprotocols=["sync.v1", f"sync.auth.{tok['sync_token']}"],
                    additional_headers={"Origin": "http://127.0.0.1:8787"},
                ):
                    reused = True
            except Exception:
                reused = False
            expect(not reused, "sync token reuse at handshake rejected")

            # Regression (M-4): reauthenticate must reject an already-consumed
            # handshake sync_token and close the socket with 4401.
            await ws.send(json.dumps({"type": "reauthenticate", "requestId": "r3", "token": tok["sync_token"]}, separators=(",", ":")))
            err_msg = None
            for _ in range(5):
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                except websockets.exceptions.ConnectionClosed:
                    break
                if msg.get("type") == "session_error":
                    err_msg = msg
                    break
            expect(err_msg is not None and err_msg.get("code") == "unauthorized",
                   "ws reauthenticate rejects already-consumed handshake token")

        # Regression (M-4): a sync_token consumed by reauthenticate on one socket
        # cannot be replayed on a subsequent socket either.
        status, tok2, _ = request("POST", f"/vaults/{vid}/sync-token", {}, token=access)
        expect(status == 200, "ws second sync token for reauth replay test")
        async with websockets.connect(
            ws_url,
            subprotocols=["sync.v1", f"sync.auth.{tok2['sync_token']}"],
            additional_headers={"Origin": "http://127.0.0.1:8787"},
        ) as ws2:
            await ws2.send(json.dumps({"type": "hello", "requestId": "r4", "clientVersion": "1.0.0", "lastKnownCursor": 0}, separators=(",", ":")))
            ack2 = json.loads(await asyncio.wait_for(ws2.recv(), 5))
            expect(ack2["type"] == "hello_ack", "ws2 hello_ack")
            await ws2.send(json.dumps({"type": "reauthenticate", "requestId": "r5", "token": newtok["sync_token"]}, separators=(",", ":")))
            err_msg2 = None
            for _ in range(5):
                try:
                    msg = json.loads(await asyncio.wait_for(ws2.recv(), 5))
                except websockets.exceptions.ConnectionClosed:
                    break
                if msg.get("type") == "session_error":
                    err_msg2 = msg
                    break
            expect(err_msg2 is not None and err_msg2.get("code") == "unauthorized",
                   "ws reauthenticate rejects previously consumed reauth token")

        # Regression (M-1): refresh-token replay revocation must immediately
        # disconnect active WebSockets belonging to that revoked session.
        replay_dev = "dev_" + ulid()
        status, r_login, _ = request("POST", "/auth/login", {**reg, "device_id": replay_dev, "device_name": "Replay WS Device"})
        expect(status == 200, "login for refresh-replay WS disconnect test")
        status, r_tok, _ = request("POST", f"/vaults/{vid}/sync-token", {}, token=r_login["access_token"])
        expect(status == 200, "sync token for refresh-replay WS disconnect test")
        async with websockets.connect(
            ws_url,
            subprotocols=["sync.v1", f"sync.auth.{r_tok['sync_token']}"],
            additional_headers={"Origin": "http://127.0.0.1:8787"},
        ) as rws:
            await rws.send(json.dumps({"type": "hello", "requestId": "r6", "clientVersion": "1.0.0", "lastKnownCursor": 0}, separators=(",", ":")))
            r_ack = json.loads(await asyncio.wait_for(rws.recv(), 5))
            expect(r_ack["type"] == "hello_ack", "replay-ws hello_ack")

            status, r_rot, _ = request("POST", "/auth/refresh", {"refresh_token": r_login["refresh_token"]})
            expect(status == 200 and r_rot["refresh_token"] != r_login["refresh_token"],
                   "replay-ws refresh rotated")
            await asyncio.sleep(3.5)
            status, r_rep, _ = request("POST", "/auth/refresh", {"refresh_token": r_login["refresh_token"]})
            expect(status == 401 and r_rep["error"]["code"] == "session_revoked",
                   "replay-ws replayed refresh revokes session")

            closed_code = None
            for _ in range(5):
                try:
                    await asyncio.wait_for(rws.recv(), 5)
                except websockets.exceptions.ConnectionClosed as closed:
                    closed_code = getattr(closed, "code", None)
                    if closed_code is None and getattr(closed, "rcvd", None) is not None:
                        closed_code = closed.rcvd.code
                    break
            expect(closed_code == 4401, f"refresh replay immediately closes active WS with 4401 (got {closed_code})")
    except Exception as e:
        print("WS TEST FAILED:", type(e).__name__, e)
        raise


def web_cookie_test():
    import http.client

    def call(method, path, body=None, extra_headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", 8787, timeout=15)
        headers = dict(extra_headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, "/api/v1" + path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        parsed = json.loads(raw) if raw and resp.getheader("Content-Type", "").startswith("application/json") else raw
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        status = resp.status
        conn.close()
        return status, parsed, set_cookies

    email = f"web-{int(time.time())}-{random.randint(1000,9999)}@example.com"
    payload = {
        "email": email,
        "password": "LoginPassword123!",
        "turnstile_token": "dev-bypass",
        "device_id": "dev_" + ulid(),
        "device_name": "Chrome on Windows",
        "platform": "web",
    }
    status, body, cookies = call("POST", "/auth/register", payload)
    expect(status == 201 and body["access_token"] is None and body["refresh_token"] is None, "web register returns null tokens in body")
    expect(any("access_token=" in c and "HttpOnly" in c and "Secure" in c for c in cookies), "web register sets access_token HttpOnly Secure cookie")
    refresh_cookie = next((c for c in cookies if c.startswith("refresh_token=")), None)
    expect(refresh_cookie is not None and "Path=/api/v1/auth" in refresh_cookie, "web register sets refresh_token cookie with scoped path")
    refresh_value = refresh_cookie.split(";")[0].split("=", 1)[1]

    status, body, _ = call("POST", "/auth/refresh", {}, {"Cookie": f"refresh_token={refresh_value}"})
    expect(status == 403, "web refresh without Origin is rejected by CSRF check")

    status, body, new_cookies = call("POST", "/auth/refresh", {}, {
        "Cookie": f"refresh_token={refresh_value}",
        "Origin": "http://127.0.0.1:8787",
    })
    expect(status == 200 and body["access_token"] is None and body["refresh_token"] is None, "web refresh rotates via cookie")
    new_refresh_cookie = next((c for c in new_cookies if c.startswith("refresh_token=")), None)
    expect(new_refresh_cookie is not None, "web refresh sets new refresh cookie")
    new_refresh_value = new_refresh_cookie.split(";")[0].split("=", 1)[1]
    new_access_cookie = next((c for c in new_cookies if c.startswith("access_token=")), None)
    expect(new_access_cookie is not None, "web refresh sets new access_token cookie")
    status, step_body, step_cookies = call("POST", "/auth/step-up", {"password": payload["password"]}, {
        "Cookie": new_access_cookie.split(";")[0],
        "Origin": "http://127.0.0.1:8787",
    })
    expect(status == 200 and step_body["access_token"] is None and step_body["step_up_expires_in"] > 0,
           "web step-up returns null access_token in body with step_up_expires_in")
    expect(any("access_token=" in c and "HttpOnly" in c for c in step_cookies),
           "web step-up refreshes HttpOnly access_token cookie")

    time.sleep(3.5)  # outlast the concurrent-duplicate grace window
    status, body, _ = call("POST", "/auth/refresh", {}, {
        "Cookie": f"refresh_token={refresh_value}",
        "Origin": "http://127.0.0.1:8787",
    })
    expect(status == 401 and body["error"]["code"] == "session_revoked", "web replayed refresh cookie revokes session")

    status, _, _ = call("POST", "/auth/logout", {}, {
        "Cookie": f"refresh_token={new_refresh_value}",
        "Origin": "http://127.0.0.1:8787",
    })
    expect(status == 204, "web logout clears cookies with Origin")


if __name__ == "__main__":
    main()
    web_cookie_test()
