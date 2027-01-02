"""WebSocket realtime protocol, M-4 reauthenticate jti consumption, and M-1 replay disconnect tests."""

from __future__ import annotations

import asyncio
import json

import websockets

from conftest import ORIGIN, WS_BASE, ApiClient, assert_status, async_wait_grace, ulid


def _ws_url(vault_id: str) -> str:
    return f"{WS_BASE}/api/v1/vaults/{vault_id}/ws"


def test_websocket_protocol_and_reauthenticate_jti_consumption(client: ApiClient, create_vault_ctx):
    """Covers hello/heartbeat/cursor_advanced/reauthenticate + M-4 single-use sync_token jti."""
    ctx = create_vault_ctx("ws")
    vid, tok_access = ctx.vault_id, ctx.account.access_token

    async def _run():
        tok = assert_status(
            client.request("POST", f"/vaults/{vid}/sync-token", {}, token=tok_access),
            200,
            msg="issue initial sync token",
        ).body
        assert tok["sync_token"] and "/ws" in tok["ws_url"]

        url = _ws_url(vid)
        async with websockets.connect(
            url,
            subprotocols=["sync.v1", f"sync.auth.{tok['sync_token']}"],
            additional_headers={"Origin": ORIGIN},
        ) as ws:
            assert ws.subprotocol == "sync.v1"
            await ws.send(
                json.dumps(
                    {"type": "hello", "requestId": "r1", "clientVersion": "1.0.0", "lastKnownCursor": 0},
                    separators=(",", ":"),
                )
            )
            ack = json.loads(await asyncio.wait_for(ws.recv(), 5))
            assert ack["type"] == "hello_ack" and "cursor" in ack and ack["reauthenticateAfterMs"] == 840000

            await ws.send('{"type":"heartbeat","requestId":"heartbeat"}')
            hb = await asyncio.wait_for(ws.recv(), 5)
            assert hb == '{"type":"heartbeat_ack","requestId":"heartbeat"}'

            # Commit from another device triggers cursor_advanced push.
            other_dev = "dev_" + ulid()
            login2 = assert_status(
                client.request("POST", "/auth/login", {**ctx.account.reg_payload, "device_id": other_dev}),
                200,
            )
            assert_status(
                client.request(
                    "POST",
                    f"/vaults/{vid}/commits",
                    {"device_id": other_dev, "mutations": [ctx.make_mutation(path=b"docs/ws-pushed.md")]},
                    token=login2.body["access_token"],
                ),
                200,
            )
            pushed = None
            for _ in range(5):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if msg.get("type") == "cursor_advanced":
                    pushed = msg
                    break
            assert pushed is not None and pushed["cursor"] >= 1

            # Reauthenticate with fresh sync_token succeeds.
            newtok = assert_status(
                client.request("POST", f"/vaults/{vid}/sync-token", {}, token=tok_access),
                200,
            ).body
            await ws.send(
                json.dumps(
                    {"type": "reauthenticate", "requestId": "r2", "token": newtok["sync_token"]},
                    separators=(",", ":"),
                )
            )
            reauth = None
            for _ in range(5):
                msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                if msg.get("type") == "reauthenticated":
                    reauth = msg
                    break
            assert reauth is not None and reauth["reauthenticateAfterMs"] == 840000

            # Handshake reuse of the first sync_token is rejected.
            reused = False
            try:
                async with websockets.connect(
                    url,
                    subprotocols=["sync.v1", f"sync.auth.{tok['sync_token']}"],
                    additional_headers={"Origin": ORIGIN},
                ):
                    reused = True
            except Exception:
                reused = False
            assert not reused, "sync token reuse at handshake must be rejected"

            # M-4: reauthenticate rejects already-consumed handshake token.
            await ws.send(
                json.dumps(
                    {"type": "reauthenticate", "requestId": "r3", "token": tok["sync_token"]},
                    separators=(",", ":"),
                )
            )
            err_msg = None
            for _ in range(5):
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), 5))
                except websockets.exceptions.ConnectionClosed:
                    break
                if msg.get("type") == "session_error":
                    err_msg = msg
                    break
            assert err_msg is not None and err_msg.get("code") == "unauthorized"

        # M-4: sync_token consumed by reauthenticate cannot be replayed on a second socket.
        tok2 = assert_status(
            client.request("POST", f"/vaults/{vid}/sync-token", {}, token=tok_access),
            200,
        ).body
        async with websockets.connect(
            url,
            subprotocols=["sync.v1", f"sync.auth.{tok2['sync_token']}"],
            additional_headers={"Origin": ORIGIN},
        ) as ws2:
            await ws2.send(
                json.dumps(
                    {"type": "hello", "requestId": "r4", "clientVersion": "1.0.0", "lastKnownCursor": 0},
                    separators=(",", ":"),
                )
            )
            ack2 = json.loads(await asyncio.wait_for(ws2.recv(), 5))
            assert ack2["type"] == "hello_ack"

            await ws2.send(
                json.dumps(
                    {"type": "reauthenticate", "requestId": "r5", "token": newtok["sync_token"]},
                    separators=(",", ":"),
                )
            )
            err_msg2 = None
            for _ in range(5):
                try:
                    msg = json.loads(await asyncio.wait_for(ws2.recv(), 5))
                except websockets.exceptions.ConnectionClosed:
                    break
                if msg.get("type") == "session_error":
                    err_msg2 = msg
                    break
            assert err_msg2 is not None and err_msg2.get("code") == "unauthorized"

    asyncio.run(_run())


def test_refresh_replay_immediately_disconnects_active_ws(client: ApiClient, replay_prep):
    """Covers M-1: refresh replay revocation closes active WebSockets with 4401."""
    ws_info = replay_prep["ws"]
    vid = ws_info["vault_id"]

    async def _run():
        r_tok = assert_status(
            client.request("POST", f"/vaults/{vid}/sync-token", {}, token=ws_info["access_token"]),
            200,
            msg="sync token for refresh-replay WS disconnect test",
        ).body
        async with websockets.connect(
            _ws_url(vid),
            subprotocols=["sync.v1", f"sync.auth.{r_tok['sync_token']}"],
            additional_headers={"Origin": ORIGIN},
        ) as rws:
            await rws.send(
                json.dumps(
                    {"type": "hello", "requestId": "r6", "clientVersion": "1.0.0", "lastKnownCursor": 0},
                    separators=(",", ":"),
                )
            )
            r_ack = json.loads(await asyncio.wait_for(rws.recv(), 5))
            assert r_ack["type"] == "hello_ack"

            await async_wait_grace(replay_prep["rotated_at"])
            assert_status(
                client.request("POST", "/auth/refresh", {"refresh_token": ws_info["old_refresh"]}),
                401,
                code="session_revoked",
                msg="replayed refresh revokes WS session",
            )

            closed_code = None
            for _ in range(5):
                try:
                    await asyncio.wait_for(rws.recv(), 5)
                except websockets.exceptions.ConnectionClosed as closed:
                    rcvd = getattr(closed, "rcvd", None)
                    closed_code = rcvd.code if rcvd is not None else getattr(closed, "code", None)
                    break
            assert closed_code == 4401, f"expected WS close 4401 on refresh replay, got {closed_code}"

    asyncio.run(_run())
