"""Web dashboard cookie permissions, CSRF, web step-up (M-2), and admin export pagination (M-5)."""

from __future__ import annotations

import pytest

from conftest import ADMIN_TOKEN, ApiClient, assert_status, ulid, wait_grace


def test_web_dashboard_permissions(client: ApiClient, create_vault_ctx):
    """Web sessions may poll purge-status and run vault-wide purge, but not file_history or /snapshot."""
    ctx = create_vault_ctx("webperm")
    vid = ctx.vault_id

    login = assert_status(
        client.request(
            "POST",
            "/auth/login",
            {
                **ctx.account.reg_payload,
                "device_id": "dev_" + ulid(),
                "device_name": "Web Dashboard Test",
                "platform": "web",
            },
            with_origin=True,
        ),
        200,
        msg="web login for permission test",
    )
    access_cookie = login.cookies.get("access_token")
    assert access_cookie, "web login must set access_token cookie"
    web_cookies = {"access_token": access_cookie}

    pstat = assert_status(
        client.request("GET", f"/vaults/{vid}/history/purge-status", cookies=web_cookies, with_origin=True),
        200,
    ).body
    assert pstat["status"] in ("idle", "running")

    dry = assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/history/purge",
            {"mode": "all_history", "dry_run": True},
            cookies=web_cookies,
            with_origin=True,
        ),
        200,
    ).body
    assert dry["status"] == "dry_run"

    assert_status(
        client.request(
            "POST",
            f"/vaults/{vid}/history/purge",
            {"mode": "file_history", "file_id": "fil_" + ulid(), "version_ids": ["ver_" + ulid()], "dry_run": True},
            cookies=web_cookies,
            with_origin=True,
        ),
        403,
        msg="web session blocked from file_history purge",
    )
    assert_status(
        client.request("GET", f"/vaults/{vid}/snapshot", cookies=web_cookies, with_origin=True),
        403,
        msg="web session blocked from native-only /snapshot",
    )


def test_web_cookie_csrf_step_up_and_replay_revocation(client: ApiClient, replay_prep):
    web = replay_prep["web"]
    reg_resp = web["reg_resp"]
    rot_resp = web["rot_resp"]

    assert reg_resp.body["access_token"] is None and reg_resp.body["refresh_token"] is None
    assert any("access_token=" in c and "HttpOnly" in c and "Secure" in c for c in reg_resp.raw_cookies)
    refresh_raw = next((c for c in reg_resp.raw_cookies if c.startswith("refresh_token=")), None)
    assert refresh_raw is not None and "Path=/api/v1/auth" in refresh_raw

    # CSRF check: cookie refresh without Origin is rejected 403.
    assert_status(
        client.request("POST", "/auth/refresh", {}, cookies={"refresh_token": web["new_refresh"]}),
        403,
        msg="web refresh without Origin rejected by CSRF check",
    )

    assert rot_resp.body["access_token"] is None and rot_resp.body["refresh_token"] is None

    # M-2: Web cookie /auth/step-up refreshes HttpOnly access_token cookie.
    step = assert_status(
        client.request(
            "POST",
            "/auth/step-up",
            {"password": web["payload"]["password"]},
            cookies={"access_token": web["new_access"]},
            with_origin=True,
        ),
        200,
        msg="web cookie step-up succeeds",
    )
    assert step.body["access_token"] is None and step.body["step_up_expires_in"] > 0
    assert any("access_token=" in c and "HttpOnly" in c for c in step.raw_cookies)

    # Replaying old web refresh cookie after grace window revokes the session.
    wait_grace(replay_prep["rotated_at"])
    assert_status(
        client.request(
            "POST",
            "/auth/refresh",
            {},
            cookies={"refresh_token": web["old_refresh"]},
            with_origin=True,
        ),
        401,
        code="session_revoked",
        msg="web replayed refresh cookie revokes session",
    )

    assert_status(
        client.request(
            "POST",
            "/auth/logout",
            {},
            cookies={"refresh_token": web["new_refresh"]},
            with_origin=True,
        ),
        204,
        msg="web logout clears cookies",
    )


@pytest.mark.skipif(not ADMIN_TOKEN, reason="ADMIN_TOKEN is not configured")
def test_admin_export_pagination(client: ApiClient, primary_account, replay_prep):
    """Covers M-5: paginated admin export envelope and cursor progression."""
    # primary_account + replay_prep web account ensure >= 2 users exist.

    assert_status(
        client.request("GET", "/admin/export?limit=1", token="wrong-token"),
        401,
        msg="admin export rejects wrong token",
    )

    page1 = assert_status(
        client.request("GET", "/admin/export?limit=1", token=ADMIN_TOKEN),
        200,
        msg="admin export page 1",
    ).body
    assert isinstance(page1.get("has_more"), bool)
    assert "next_after_user_id" in page1
    assert isinstance(page1.get("users"), list) and len(page1["users"]) == 1
    assert isinstance(page1.get("vaults"), list) and isinstance(page1.get("sessions"), list)

    if page1["has_more"]:
        cursor = page1["next_after_user_id"]
        assert cursor
        page2 = assert_status(
            client.request(
                "GET",
                f"/admin/export?limit=1&after_user_id={cursor}",
                token=ADMIN_TOKEN,
            ),
            200,
            msg="admin export page 2",
        ).body
        assert len(page2["users"]) >= 1
        assert page2["users"][0]["id"] != page1["users"][0]["id"]
