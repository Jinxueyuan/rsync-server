"""Blob upload/download, commit validation (H-2/L-3/L-2), concurrency, and snapshot tests."""

from __future__ import annotations

import os
import threading

from conftest import ApiClient, assert_status, sha256_hex, ulid


def test_blob_upload_download_idempotency_and_hash_check(client: ApiClient, create_vault_ctx):
    ctx = create_vault_ctx("blobs")
    vid, tok = ctx.vault_id, ctx.account.access_token

    new_blob = b"\x01" + os.urandom(150)
    new_hash = sha256_hex(new_blob)

    missing = assert_status(
        client.request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [new_hash]}, token=tok),
        200,
        msg="missing blob reported",
    ).body["missing"]
    assert missing == [new_hash]

    uploaded = assert_status(
        client.request("PUT", f"/vaults/{vid}/blobs/{new_hash}", token=tok, raw=new_blob),
        201,
        msg="blob uploaded 201",
    ).body
    assert uploaded["hash"] == new_hash and uploaded["size_bytes"] == len(new_blob)

    assert_status(
        client.request("PUT", f"/vaults/{vid}/blobs/{new_hash}", token=tok, raw=new_blob),
        200,
        msg="duplicate blob upload idempotent 200",
    )
    assert assert_status(
        client.request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [new_hash]}, token=tok),
        200,
    ).body["missing"] == []

    wrong_hash = sha256_hex(b"some other content")
    assert_status(
        client.request("PUT", f"/vaults/{vid}/blobs/{wrong_hash}", token=tok, raw=new_blob),
        400,
        msg="blob content/hash mismatch rejected",
    )
    assert assert_status(
        client.request("POST", f"/vaults/{vid}/blobs/missing", {"hashes": [wrong_hash]}, token=tok),
        200,
    ).body["missing"] == [wrong_hash]

    dl = assert_status(
        client.request("GET", f"/vaults/{vid}/blobs/{new_hash}", token=tok),
        200,
        msg="blob downloaded",
    )
    assert dl.body == new_blob
    assert "immutable" in dl.headers.get("Cache-Control", "")


def test_commit_bounds_missing_blobs_and_ciphertext_bytes(client: ApiClient, create_vault_ctx):
    """Covers missing_blobs (409), H-2 chunk cap (>8192), L-3 exact ciphertext_bytes, and device spoof."""
    ctx = create_vault_ctx("bounds")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    missing_hash = sha256_hex(b"not-uploaded")
    resp = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [ctx.make_mutation(chunks=[missing_hash])]},
            token=tok,
        ),
        409,
        code="missing_blobs",
        msg="commit rejects missing blobs",
    )
    assert resp.body["error"]["details"]["missing"] == [missing_hash]

    # H-2: >8192 chunks rejected.
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(
                        path=b"docs/too-many-chunks.md",
                        ciphertext_bytes=len(ctx.blob) * 8193,
                        chunks=[ctx.blob_hash] * 8193,
                    )
                ],
            },
            token=tok,
        ),
        400,
        code="bad_request",
        msg="commit exceeding 8192 chunks rejected",
    )

    # L-3: ciphertext_bytes must match exact sum of referenced blob sizes.
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(
                        path=b"docs/bad-size-1.md",
                        ciphertext_bytes=len(ctx.blob) + 1,
                        chunks=[ctx.blob_hash],
                    )
                ],
            },
            token=tok,
        ),
        400,
        code="bad_request",
        msg="mismatched ciphertext_bytes rejected",
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(
                        path=b"docs/bad-size-dup.md",
                        ciphertext_bytes=len(ctx.blob),
                        chunks=[ctx.blob_hash, ctx.blob_hash],
                    )
                ],
            },
            token=tok,
        ),
        400,
        code="bad_request",
        msg="duplicate chunk size mismatch rejected",
    )

    # Spoofed X-Session-Device-Id rejected 403.
    spoof_dev = "dev_" + ulid()
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": spoof_dev, "mutations": [ctx.make_mutation(path=b"docs/spoof.md")]},
            token=tok,
            headers={"X-Session-Device-Id": spoof_dev},
        ),
        403,
        msg="spoofed device header rejected",
    )


def test_stale_revision_batch_commit_and_idempotency(client: ApiClient, create_vault_ctx):
    """Covers stale_revision, batch sequential visibility, and L-2 idempotency payload mismatch."""
    ctx = create_vault_ctx("idem")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    mut = ctx.make_mutation(path=b"docs/rev.md")
    c1 = assert_status(
        client.request("POST", f"/vaults/{vid}/commits", {"device_id": dev, "mutations": [mut]}, token=tok),
        200,
        msg="commit rev 1",
    ).body
    assert c1["results"][0]["revision"] == 1 and c1["cursor"] >= 1

    stale = assert_status(
        client.request("POST", f"/vaults/{vid}/commits", {"device_id": dev, "mutations": [mut]}, token=tok),
        409,
        code="stale_revision",
        msg="stale revision detected",
    )
    assert stale.body["error"]["details"]["current_revision"] == 1

    # Batch commit: sequential mutations observe each other.
    batch_file = "fil_" + ulid()
    batch_path = b"docs/batch.md"
    batch_res = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(file_id=batch_file, base_revision=0, path=batch_path),
                    ctx.make_mutation(file_id=batch_file, base_revision=1, path=batch_path),
                    {"op": "delete", "file_id": batch_file, "base_revision": 2},
                    ctx.make_mutation(base_revision=0, path=batch_path),
                ],
            },
            token=tok,
        ),
        200,
        msg="batch commit mutations observe each other",
    ).body
    assert [r["revision"] for r in batch_res["results"]] == [1, 2, 3, 1]

    # Idempotency: replay returns cached 200; blank key -> 400; different payload -> 409 (L-2).
    idem_file = "fil_" + ulid()
    idem_key = "idem-" + ulid()
    idem_payload = {
        "device_id": dev,
        "idempotency_key": idem_key,
        "mutations": [ctx.make_mutation(file_id=idem_file, path=b"docs/idem.md", enc_path=b"enc-idem")],
    }
    first = assert_status(
        client.request("POST", f"/vaults/{vid}/commits", idem_payload, token=tok),
        200,
        msg="idempotent commit initial request",
    ).body
    replay = assert_status(
        client.request("POST", f"/vaults/{vid}/commits", idem_payload, token=tok),
        200,
        msg="idempotent commit replay returns cached response",
    ).body
    assert replay["cursor"] == first["cursor"] and replay["results"] == first["results"]

    assert_status(
        client.request("POST", f"/vaults/{vid}/commits", {**idem_payload, "idempotency_key": "   "}, token=tok),
        400,
        msg="blank idempotency_key rejected",
    )
    diff_payload = {
        "device_id": dev,
        "idempotency_key": idem_key,
        "mutations": [ctx.make_mutation(file_id=idem_file, path=b"docs/idem-other.md", enc_path=b"enc-other")],
    }
    assert_status(
        client.request("POST", f"/vaults/{vid}/commits", diff_payload, token=tok),
        409,
        code="conflict",
        msg="idempotency_key reused with different mutations rejected 409",
    )


def test_concurrent_blob_upload_commit_race_and_snapshot(client: ApiClient, create_vault_ctx):
    ctx = create_vault_ctx("snap")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    # Concurrent upload of same blob.
    race_blob = b"\x01" + os.urandom(149)
    race_hash = sha256_hex(race_blob)
    upload_res = []
    barrier = threading.Barrier(2)

    def _upload():
        barrier.wait()
        upload_res.append(client.request("PUT", f"/vaults/{vid}/blobs/{race_hash}", token=tok, raw=race_blob))

    threads = [threading.Thread(target=_upload) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(r.status in (200, 201) for r in upload_res), [r.status for r in upload_res]

    race_file = "fil_" + ulid()
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(
                        file_id=race_file,
                        path=b"docs/race-upload.md",
                        ciphertext_bytes=len(race_blob),
                        chunks=[race_hash],
                    )
                ],
            },
            token=tok,
        ),
        200,
        msg="commit referencing concurrently uploaded blob",
    )

    # Concurrent commits racing on the same path: exactly one wins.
    commit_res = []
    c_barrier = threading.Barrier(2)

    def _commit():
        c_barrier.wait()
        commit_res.append(
            client.request(
                "POST",
                f"/vaults/{vid}/commits",
                {"device_id": dev, "mutations": [ctx.make_mutation(path=b"docs/race-path.md")]},
                token=tok,
            )
        )

    threads = [threading.Thread(target=_commit) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(r.status for r in commit_res) == [200, 409]

    # Add a deleted file + another active file to verify snapshot pagination & exclusion.
    active2 = "fil_" + ulid()
    gone_file = "fil_" + ulid()
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(file_id=active2, path=b"docs/active2.md"),
                    ctx.make_mutation(file_id=gone_file, path=b"docs/gone.md"),
                    {"op": "delete", "file_id": gone_file, "base_revision": 1},
                ],
            },
            token=tok,
        ),
        200,
        msg="setup snapshot files",
    )

    snap_files = []
    snap_cursor = None
    after_fid = None
    while True:
        q = f"/vaults/{vid}/snapshot?limit=2" + (f"&after_file_id={after_fid}" if after_fid else "")
        snap = assert_status(client.request("GET", q, token=tok), 200, msg="snapshot page").body
        if snap_cursor is None:
            snap_cursor = snap["snapshot_cursor"]
        snap_files.extend(snap["files"])
        if not snap["has_more"]:
            assert snap["next_after_file_id"] is None
            break
        after_fid = snap["next_after_file_id"]
        assert after_fid is not None

    snap_ids = {f["file_id"] for f in snap_files}
    assert race_file in snap_ids and active2 in snap_ids
    assert gone_file not in snap_ids

    tail = assert_status(
        client.request("GET", f"/vaults/{vid}/changes?after_cursor={snap_cursor}&limit=20", token=tok),
        200,
        msg="changes after snapshot_cursor",
    ).body
    assert tail["changes"] == []
