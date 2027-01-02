"""Versions, delete/restore, path conflict, purge, tombstone survival, and L-2 coalescing tests."""

from __future__ import annotations

from conftest import ApiClient, assert_status, b64u, sha256_hex, ulid


def test_versions_delete_restore_and_path_conflict(client: ApiClient, create_vault_ctx):
    ctx = create_vault_ctx("history")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    file_id = "fil_" + ulid()
    mut = ctx.make_mutation(file_id=file_id, path=b"docs/readme.md")
    c1 = assert_status(
        client.request("POST", f"/vaults/{vid}/commits", {"device_id": dev, "mutations": [mut]}, token=tok),
        200,
        msg="initial upsert",
    ).body
    version1 = c1["results"][0]["version_id"]

    changes = assert_status(
        client.request("GET", f"/vaults/{vid}/changes?after_cursor=0&limit=100", token=tok),
        200,
        msg="changes returns upsert",
    ).body
    assert len(changes["changes"]) == 1 and changes["changes"][0]["path_hash"] == mut["path_hash"]

    versions = assert_status(
        client.request("GET", f"/vaults/{vid}/files/{file_id}/versions", token=tok),
        200,
        msg="versions listed",
    ).body
    assert versions["versions"][0]["is_current"] and versions["current_version_id"] == version1

    del_res = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [{"op": "delete", "file_id": file_id, "base_revision": 1}]},
            token=tok,
        ),
        200,
        msg="delete creates tombstone rev 2",
    ).body
    assert del_res["results"][0]["status"] == "deleted" and del_res["results"][0]["revision"] == 2

    deleted = assert_status(client.request("GET", f"/vaults/{vid}/deleted", token=tok), 200).body
    assert len(deleted["items"]) == 1 and deleted["items"][0]["last_content_version_id"] == version1

    restored = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/files/{file_id}/restore",
            {"target_version_id": version1, "expected_revision": 2, "device_id": dev},
            token=tok,
        ),
        200,
        msg="restore creates rev 3",
    ).body
    assert restored["new_revision"] == 3

    # Delete again, occupy same path with another file, restore -> 409 path_conflict -> override succeeds.
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [{"op": "delete", "file_id": file_id, "base_revision": 3}]},
            token=tok,
        ),
        200,
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [ctx.make_mutation(path=b"docs/readme.md")]},
            token=tok,
        ),
        200,
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/files/{file_id}/restore",
            {"target_version_id": version1, "expected_revision": 4, "device_id": dev},
            token=tok,
        ),
        409,
        code="path_conflict",
        msg="restore detects active path conflict",
    )
    restored2 = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/files/{file_id}/restore",
            {
                "target_version_id": version1,
                "expected_revision": 4,
                "override_encrypted_path": b64u(b"encrypted-path-renamed"),
                "override_path_hash": sha256_hex(b"docs/readme-2.md"),
                "device_id": dev,
            },
            token=tok,
        ),
        200,
        msg="restore with override path succeeds",
    ).body
    assert restored2["new_revision"] == 5


def test_purge_modes_and_tombstone_survival(client: ApiClient, create_vault_ctx):
    ctx = create_vault_ctx("purge")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    # Create a file with two revisions (using a second device so it doesn't coalesce)
    # plus a deleted file to test all_history and deleted_only purge.
    f1 = "fil_" + ulid()
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [ctx.make_mutation(file_id=f1, path=b"docs/hist.md")]},
            token=tok,
        ),
        200,
    )
    dev2 = "dev_" + ulid()
    login2 = assert_status(
        client.request("POST", "/auth/login", {**ctx.account.reg_payload, "device_id": dev2}),
        200,
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev2, "mutations": [ctx.make_mutation(file_id=f1, base_revision=1, path=b"docs/hist.md")]},
            token=login2.body["access_token"],
        ),
        200,
    )

    dry = assert_status(
        client.request("POST", f"/vaults/{vid}/history/purge", {"mode": "all_history", "dry_run": True}, token=tok),
        200,
        msg="purge dry_run estimates",
    ).body
    assert dry["dry_run"] is True and dry["deleted_versions"] >= 1

    real = assert_status(
        client.request("POST", f"/vaults/{vid}/history/purge", {"mode": "all_history", "dry_run": False}, token=tok),
        202,
        msg="purge real returns 202 gc_scheduled",
    ).body
    assert real["status"] == "gc_scheduled"

    pstat = assert_status(client.request("GET", f"/vaults/{vid}/history/purge-status", token=tok), 200).body
    assert pstat["status"] in ("idle", "running")

    # Tombstone survival under deleted_only purge.
    gone_file = "fil_" + ulid()
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [ctx.make_mutation(file_id=gone_file, path=b"docs/gone.md")]},
            token=tok,
        ),
        200,
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [{"op": "delete", "file_id": gone_file, "base_revision": 1}]},
            token=tok,
        ),
        200,
    )
    assert_status(
        client.request("POST", f"/vaults/{vid}/history/purge", {"mode": "deleted_only", "dry_run": False}, token=tok),
        202,
    )

    changes = assert_status(
        client.request("GET", f"/vaults/{vid}/changes?after_cursor=0&limit=200", token=tok),
        200,
    ).body["changes"]
    tombstones = [c for c in changes if c["file_id"] == gone_file and c["op"] == "delete"]
    assert len(tombstones) == 1 and tombstones[0]["revision"] == 2 and tombstones[0]["deleted_at"] is not None
    assert tombstones[0]["encrypted_path"] is None and tombstones[0]["chunks"] is None


def test_duplicate_delete_file_history_protection_and_coalescing(client: ApiClient, create_vault_ctx):
    """Covers L-2: duplicate delete 409, file_history last-content protection, and coalescing scrub."""
    ctx = create_vault_ctx("l2proto")
    vid, tok, dev = ctx.vault_id, ctx.account.access_token, ctx.account.device_id

    dup_file = "fil_" + ulid()
    c1 = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [ctx.make_mutation(file_id=dup_file, path=b"docs/dup-delete.md")]},
            token=tok,
        ),
        200,
    ).body
    dup_v1 = c1["results"][0]["version_id"]

    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [{"op": "delete", "file_id": dup_file, "base_revision": 1}]},
            token=tok,
        ),
        200,
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {"device_id": dev, "mutations": [{"op": "delete", "file_id": dup_file, "base_revision": 2}]},
            token=tok,
        ),
        409,
        code="conflict",
        msg="duplicate delete on already-deleted file rejected 409",
    )

    # file_history purge must preserve last content version of deleted file.
    dry = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/history/purge",
            {"mode": "file_history", "file_id": dup_file, "version_ids": [dup_v1], "dry_run": True},
            token=tok,
        ),
        200,
    ).body
    assert dry["deleted_versions"] == 0

    real = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/history/purge",
            {"mode": "file_history", "file_id": dup_file, "version_ids": [dup_v1], "dry_run": False},
            token=tok,
        ),
        202,
    ).body
    assert real["deleted_versions"] == 0

    deleted_items = assert_status(client.request("GET", f"/vaults/{vid}/deleted", token=tok), 200).body["items"]
    assert any(i["file_id"] == dup_file and i["last_content_version_id"] == dup_v1 for i in deleted_items)

    restored = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/files/{dup_file}/restore",
            {"target_version_id": dup_v1, "expected_revision": 2, "device_id": dev},
            token=tok,
        ),
        200,
    ).body
    assert restored["new_revision"] == 3

    # Same-device coalescing scrubs superseded changelog snapshot columns.
    coal_file = "fil_" + ulid()
    c_v1 = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [ctx.make_mutation(file_id=coal_file, path=b"docs/coalesce.md", enc_path=b"coal-v1")],
            },
            token=tok,
        ),
        200,
    ).body
    coal_v1 = c_v1["results"][0]["version_id"]
    start_cursor = c_v1["cursor"] - 1

    c_v2 = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/commits",
            {
                "device_id": dev,
                "mutations": [
                    ctx.make_mutation(
                        file_id=coal_file,
                        base_revision=1,
                        path=b"docs/coalesce.md",
                        enc_path=b"coal-v2",
                    )
                ],
            },
            token=tok,
        ),
        200,
    ).body
    coal_v2 = c_v2["results"][0]["version_id"]

    coal_changes = assert_status(
        client.request("GET", f"/vaults/{vid}/changes?after_cursor={start_cursor}&limit=50", token=tok),
        200,
    ).body["changes"]
    rows = {c["version_id"]: c for c in coal_changes if c["file_id"] == coal_file}
    assert coal_v1 in rows and coal_v2 in rows
    assert rows[coal_v1]["encrypted_path"] is None and rows[coal_v1]["chunks"] is None
    assert rows[coal_v2]["encrypted_path"] is not None and rows[coal_v2]["chunks"] == [ctx.blob_hash]
