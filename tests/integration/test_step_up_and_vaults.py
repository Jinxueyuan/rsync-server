"""Dashboard, vault CRUD, key-envelope rotation, and M-2 step-up enforcement tests."""

from __future__ import annotations

import os

from conftest import ApiClient, UserAccount, assert_status, b64u, make_key_envelope, ulid


def test_dashboard_etag_and_vault_validation(client: ApiClient, primary_account: UserAccount):
    acct = primary_account

    dash = assert_status(
        client.request("GET", "/dashboard/vaults", token=acct.access_token),
        200,
        msg="dashboard empty ok",
    )
    assert dash.body["quota_bytes"] == 10737418240
    etag = dash.headers.get("ETag") or dash.headers.get("etag")
    assert etag, "dashboard must return ETag"

    assert_status(
        client.request(
            "GET",
            "/dashboard/vaults",
            token=acct.access_token,
            headers={"If-None-Match": etag},
        ),
        304,
        msg="dashboard If-None-Match returns 304",
    )

    envelope = make_key_envelope(1)
    vname = f"Test Vault-{ulid()[:8]}"
    created = assert_status(
        client.request("POST", "/vaults", {"name": vname, "key_envelope": envelope}, token=acct.access_token),
        201,
        msg="vault created",
    )
    vid = created.body["id"]
    assert vid.startswith("vlt_")

    assert_status(
        client.request("POST", "/vaults", {"name": vname, "key_envelope": envelope}, token=acct.access_token),
        409,
        code="name_conflict",
        msg="duplicate vault name rejected",
    )

    bad_env = {**envelope, "kdf_params": {"m_kib": 10**12, "t": 3, "p": 1}}
    assert_status(
        client.request("POST", "/vaults", {"name": "Bad KDF", "key_envelope": bad_env}, token=acct.access_token),
        400,
        msg="oversized argon2 params rejected",
    )

    patched = assert_status(
        client.request(
            "PATCH",
            f"/vaults/{vid}",
            {"name": f"Renamed-{ulid()[:8]}", "retention_days": 7, "max_versions": 5},
            token=acct.access_token,
        ),
        200,
        msg="vault patched",
    ).body
    assert patched["retention_days"] == 7 and patched["max_versions"] == 5


def test_key_envelope_cas_step_up_and_recovery_protection(client: ApiClient, primary_account: UserAccount):
    """Covers key rotation CAS + M-2 step-up enforcement + allow_clear_recovery."""
    acct = primary_account
    envelope = make_key_envelope(1)
    vid = assert_status(
        client.request("POST", "/vaults", {"name": f"StepUp Vault-{ulid()[:8]}", "key_envelope": envelope}, token=acct.access_token),
        201,
        msg="create vault for step-up test",
    ).body["id"]

    got = assert_status(
        client.request("GET", f"/vaults/{vid}/key-envelope", token=acct.access_token),
        200,
        msg="get initial key envelope",
    ).body
    assert got["key_envelope"]["kdf_salt"] == envelope["kdf_salt"]

    # Rotate 1 -> 2 with recovery fields.
    rotated_v2 = {**envelope, **make_key_envelope(2, with_recovery=True)}
    rot = assert_status(
        client.request(
            "PUT",
            f"/vaults/{vid}/key-envelope",
            {"expected_key_version": 1, "key_envelope": rotated_v2},
            token=acct.access_token,
        ),
        200,
        msg="key envelope rotation 1->2",
    ).body
    assert rot["key_envelope"]["key_version"] == 2
    assert rot["key_envelope"]["recovery_wrapped_vault_key"] == rotated_v2["recovery_wrapped_vault_key"]

    # Stale expected_key_version -> 409 CAS mismatch.
    assert_status(
        client.request(
            "PUT",
            f"/vaults/{vid}/key-envelope",
            {"expected_key_version": 1, "key_envelope": rotated_v2},
            token=acct.access_token,
        ),
        409,
        msg="key envelope CAS mismatch",
    )

    # Refresh produces an access token with step_up_at=None -> blocked on all 3 protected routes.
    step_dev = "dev_" + ulid()
    login = assert_status(
        client.request("POST", "/auth/login", {**acct.reg_payload, "device_id": step_dev}),
        200,
        msg="login for step-up test",
    )
    refreshed = assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": login.body["refresh_token"]}),
        200,
        msg="refresh clears step_up_at",
    )
    no_step_access = refreshed.body["access_token"]

    v3_no_recovery = {**envelope, "key_version": 3, "wrapped_vault_key": b64u(os.urandom(48))}
    assert_status(
        client.request(
            "PUT",
            f"/vaults/{vid}/key-envelope",
            {"expected_key_version": 2, "key_envelope": v3_no_recovery},
            token=no_step_access,
        ),
        403,
        code="step_up_required",
        msg="refreshed token rejected on key-envelope rotation",
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/history/purge",
            {"mode": "all_history", "dry_run": True},
            token=no_step_access,
        ),
        403,
        code="step_up_required",
        msg="refreshed token rejected on history/purge",
    )
    assert_status(
        client.request("DELETE", f"/vaults/{vid}", token=no_step_access),
        403,
        code="step_up_required",
        msg="refreshed token rejected on vault delete",
    )

    # /auth/step-up rejects wrong password, succeeds with right password.
    assert_status(
        client.request("POST", "/auth/step-up", {"password": "wrong-password-123"}, token=no_step_access),
        401,
        msg="step-up rejects wrong password",
    )
    stepped = assert_status(
        client.request("POST", "/auth/step-up", {"password": acct.password}, token=no_step_access),
        200,
        msg="step-up succeeds with valid password",
    ).body
    assert stepped["access_token"] and stepped["step_up_expires_in"] > 0
    stepped_access = stepped["access_token"]

    # Clearing existing recovery envelope requires allow_clear_recovery=True.
    assert_status(
        client.request(
            "PUT",
            f"/vaults/{vid}/key-envelope",
            {"expected_key_version": 2, "key_envelope": v3_no_recovery},
            token=stepped_access,
        ),
        400,
        code="bad_request",
        msg="clearing recovery envelope without opt-in rejected",
    )
    cleared = assert_status(
        client.request(
            "PUT",
            f"/vaults/{vid}/key-envelope",
            {"expected_key_version": 2, "key_envelope": v3_no_recovery, "allow_clear_recovery": True},
            token=stepped_access,
        ),
        200,
        msg="clearing recovery envelope succeeds with allow_clear_recovery=True",
    ).body
    assert cleared["key_envelope"]["key_version"] == 3
    assert cleared["key_envelope"].get("recovery_wrapped_vault_key") is None


def test_vault_delete_rejects_subsequent_commits(client: ApiClient, create_vault_ctx):
    ctx = create_vault_ctx("delvault")
    mut = ctx.make_mutation(path=b"docs/before-delete.md")
    assert_status(
        client.request(
            "POST",
            f"/vaults/{ctx.vault_id}/commits",
            {"device_id": ctx.account.device_id, "mutations": [mut]},
            token=ctx.account.access_token,
        ),
        200,
        msg="commit before vault delete",
    )

    assert_status(
        client.request("DELETE", f"/vaults/{ctx.vault_id}", token=ctx.account.access_token),
        202,
        msg="vault delete accepted 202",
    )
    assert_status(
        client.request(
            "POST",
            f"/vaults/{ctx.vault_id}/commits",
            {
                "device_id": ctx.account.device_id,
                "mutations": [{"op": "delete", "file_id": mut["file_id"], "base_revision": 1}],
            },
            token=ctx.account.access_token,
        ),
        (404, 410),
        msg="commit after vault delete rejected",
    )
