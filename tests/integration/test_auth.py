"""Authentication, refresh rotation/replay, sessions, and public health/config tests."""

from __future__ import annotations

import threading

from conftest import ApiClient, UserAccount, assert_status, ulid, wait_grace


def test_register_login_and_sessions(client: ApiClient, primary_account: UserAccount):
    acct = primary_account
    assert acct.user_id.startswith("usr_")
    assert acct.access_token and acct.refresh_token.startswith("rt_")

    resp = client.request("POST", "/auth/login", {**acct.reg_payload, "password": "wrong-password-123"})
    assert_status(resp, 401, code="unauthorized", msg="wrong password rejected")

    login2 = assert_status(
        client.request(
            "POST",
            "/auth/login",
            {**acct.reg_payload, "device_id": "dev_" + ulid(), "device_name": "Second Device"},
        ),
        200,
        msg="login succeeds",
    ).body

    sessions = assert_status(
        client.request("GET", "/auth/sessions", token=login2["access_token"]),
        200,
        msg="sessions listed",
    ).body["sessions"]
    assert len(sessions) >= 2
    current = next(s for s in sessions if s["is_current"])
    assert current["id"] == login2["session_id"]

    assert_status(
        client.request("POST", "/auth/logout", {}, token=login2["access_token"]),
        204,
        msg="logout returns 204",
    )


def test_concurrent_refresh_race_has_single_winner(client: ApiClient, primary_account: UserAccount):
    login = assert_status(
        client.request("POST", "/auth/login", {**primary_account.reg_payload, "device_id": "dev_" + ulid()}),
        200,
        msg="login for concurrent refresh",
    )
    race_refresh = login.body["refresh_token"]

    results = []
    barrier = threading.Barrier(2)

    def _race():
        barrier.wait()
        results.append(client.request("POST", "/auth/refresh", {"refresh_token": race_refresh}))

    threads = [threading.Thread(target=_race) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    statuses = sorted(r.status for r in results)
    assert statuses[0] == 200 and statuses[1] in (401, 409), f"unexpected race statuses: {statuses}"

    winner = next(r for r in results if r.status == 200)
    assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": winner.body["refresh_token"]}),
        200,
        msg="winner refresh token still works after race",
    )


def test_public_health_config_and_email_endpoints(client: ApiClient, primary_account: UserAccount):
    health = assert_status(client.request("GET", "/health"), 200, msg="health endpoint").body
    assert health["status"] == "ok" and health["db"] == "ok" and health["version"]

    cfg = assert_status(client.request("GET", "/config"), 200, msg="public config").body
    assert cfg["turnstile_site_key"] is None and cfg["email_verification_enabled"] is False

    forgot = assert_status(
        client.request("POST", "/auth/forgot-password", {"email": primary_account.email, "turnstile_token": "dev"}),
        200,
        msg="forgot-password generic 200",
    ).body
    assert forgot["status"] == "ok"

    resend = assert_status(
        client.request("POST", "/auth/resend-verification", {"email": primary_account.email}),
        200,
        msg="resend-verification generic 200",
    ).body
    assert resend["status"] == "ok"

    assert_status(
        client.request("POST", "/auth/verify-email", {"token": "invalid-token"}),
        400,
        msg="verify-email invalid token 400",
    )


def test_replayed_refresh_token_revokes_session(client: ApiClient, replay_prep):
    wait_grace(replay_prep["rotated_at"])
    native = replay_prep["native"]

    assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": native["old_refresh"]}),
        401,
        code="session_revoked",
        msg="replayed refresh token revokes session",
    )
    assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": native["new_refresh"]}),
        401,
        code="session_revoked",
        msg="revoked session cannot refresh",
    )
