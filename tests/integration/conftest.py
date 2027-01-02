"""Shared fixtures, HTTP client, and helpers for rsync-server integration tests.

Run against a local `wrangler dev` server:
    uv run --no-project --with pytest --with websockets pytest tests/integration -v

Override target server with `RSYNC_BASE_URL` (default: http://127.0.0.1:8787).
Set `ADMIN_TOKEN` to enable admin export pagination tests.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import random
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import pytest

BASE_URL = os.environ.get("RSYNC_BASE_URL", "http://127.0.0.1:8787").rstrip("/")
_PARSED = urllib.parse.urlparse(BASE_URL)
ORIGIN = f"{_PARSED.scheme}://{_PARSED.netloc}"
WS_SCHEME = "wss" if _PARSED.scheme == "https" else "ws"
WS_BASE = f"{WS_SCHEME}://{_PARSED.netloc}{_PARSED.path.rstrip('/')}"
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
REPLAY_GRACE_WAIT_S = 3.5


def ulid() -> str:
    """Generate a Crockford base32 ULID-shaped identifier."""
    return "".join(ALPHABET[0] if i == 0 else random.choice(ALPHABET) for i in range(26))


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_key_envelope(key_version: int = 1, *, with_recovery: bool = False) -> dict[str, Any]:
    env: dict[str, Any] = {
        "kdf_algorithm": "argon2id",
        "kdf_salt": b64u(os.urandom(32)),
        "kdf_params": {"m_kib": 65536, "t": 3, "p": 1},
        "wrapped_vault_key": b64u(os.urandom(48)),
        "wrap_nonce": b64u(os.urandom(24)),
        "key_version": key_version,
    }
    if with_recovery:
        env["recovery_wrapped_vault_key"] = b64u(os.urandom(48))
        env["recovery_wrap_nonce"] = b64u(os.urandom(24))
    return env


def unique_email(prefix: str = "user") -> str:
    return f"{prefix}-{int(time.time())}-{random.randint(10000, 99999)}@example.com"


def wait_grace(rotated_at: float, grace_s: float = REPLAY_GRACE_WAIT_S) -> None:
    """Sleep only the remaining time needed to clear the refresh replay grace window."""
    remaining = grace_s - (time.monotonic() - rotated_at)
    if remaining > 0:
        time.sleep(remaining)


async def async_wait_grace(rotated_at: float, grace_s: float = REPLAY_GRACE_WAIT_S) -> None:
    """Async variant of `wait_grace` for WebSocket tests."""
    import asyncio

    remaining = grace_s - (time.monotonic() - rotated_at)
    if remaining > 0:
        await asyncio.sleep(remaining)


@dataclass
class ApiResponse:
    status: int
    body: Any
    headers: dict[str, str]
    raw_cookies: list[str] = field(default_factory=list)

    @property
    def cookies(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for item in self.raw_cookies:
            pair = item.split(";", 1)[0]
            if "=" in pair:
                k, v = pair.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def error_code(self) -> str | None:
        if isinstance(self.body, dict):
            err = self.body.get("error")
            if isinstance(err, dict):
                return err.get("code")
        return None


class ApiClient:
    """Thread-safe HTTP/HTTPS client bound to `RSYNC_BASE_URL`."""

    def __init__(self, base_url: str = BASE_URL, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlparse(base_url.rstrip("/"))
        self.scheme = parsed.scheme
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.timeout = timeout

    def _open(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        token: str | None = None,
        headers: dict[str, str] | None = None,
        raw: bytes | None = None,
        cookies: dict[str, str] | None = None,
        with_origin: bool = False,
    ) -> ApiResponse:
        hdrs = dict(headers or {})
        data: bytes | None = None
        if raw is not None:
            data = raw
            hdrs.setdefault("Content-Type", "application/octet-stream")
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        if cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        if with_origin:
            hdrs.setdefault("Origin", self.origin)

        conn = self._open()
        try:
            conn.request(method, f"{self.base_path}/api/v1{path}", body=data, headers=hdrs)
            resp = conn.getresponse()
            payload = resp.read()
            ct = resp.getheader("Content-Type", "")
            if payload and "json" in ct:
                try:
                    parsed: Any = json.loads(payload)
                except ValueError:
                    parsed = payload
            else:
                parsed = payload
            raw_cookies = resp.headers.get_all("Set-Cookie") or []
            return ApiResponse(
                status=resp.status,
                body=parsed,
                headers=dict(resp.headers.items()),
                raw_cookies=raw_cookies,
            )
        finally:
            conn.close()


def assert_status(
    resp: ApiResponse,
    expected: int | tuple[int, ...],
    *,
    code: str | None = None,
    msg: str = "",
) -> ApiResponse:
    ok = resp.status in expected if isinstance(expected, tuple) else resp.status == expected
    assert ok, f"{msg}: expected HTTP {expected}, got {resp.status}; body={resp.body!r}"
    if code is not None:
        actual_code = resp.error_code()
        assert actual_code == code, (
            f"{msg}: expected error.code={code!r}, got {actual_code!r}; body={resp.body!r}"
        )
    return resp


@dataclass
class UserAccount:
    email: str
    password: str
    device_id: str
    user_id: str
    session_id: str
    access_token: str
    refresh_token: str

    @property
    def reg_payload(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "password": self.password,
            "turnstile_token": "dev-bypass",
            "device_id": self.device_id,
            "device_name": "Integration Test",
            "platform": "windows",
        }


@dataclass
class VaultContext:
    account: UserAccount
    vault_id: str
    envelope: dict[str, Any]
    blob: bytes
    blob_hash: str

    def make_mutation(
        self,
        *,
        file_id: str | None = None,
        base_revision: int = 0,
        path: bytes = b"docs/readme.md",
        enc_path: bytes = b"encrypted-path",
        enc_meta: bytes = b"encrypted-meta",
        ciphertext_bytes: int | None = None,
        chunks: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "op": "upsert",
            "file_id": file_id or ("fil_" + ulid()),
            "base_revision": base_revision,
            "encrypted_path": b64u(enc_path),
            "path_hash": sha256_hex(path),
            "encrypted_meta": b64u(enc_meta),
            "ciphertext_bytes": len(self.blob) if ciphertext_bytes is None else ciphertext_bytes,
            "chunks": [self.blob_hash] if chunks is None else chunks,
        }


@pytest.fixture(scope="session")
def client() -> ApiClient:
    return ApiClient(BASE_URL)


@pytest.fixture(scope="session")
def register_user(client: ApiClient):
    def _register(prefix: str = "user", password: str = "LoginPassword123!") -> UserAccount:
        email = unique_email(prefix)
        device_id = "dev_" + ulid()
        payload = {
            "email": email,
            "password": password,
            "turnstile_token": "dev-bypass",
            "device_id": device_id,
            "device_name": "Integration Test",
            "platform": "windows",
        }
        resp = assert_status(
            client.request("POST", "/auth/register", payload),
            201,
            msg="register test user",
        )
        return UserAccount(
            email=email,
            password=password,
            device_id=device_id,
            user_id=resp.body["user"]["id"],
            session_id=resp.body["session_id"],
            access_token=resp.body["access_token"],
            refresh_token=resp.body["refresh_token"],
        )

    return _register


@pytest.fixture(scope="session")
def primary_account(register_user) -> UserAccount:
    """Single shared test account per pytest session (avoids exhausting /auth/register IP rate limits
    on repeated local runs while keeping every test isolated via its own vault/device session).
    """
    return register_user("main")


@pytest.fixture(scope="session")
def create_vault_ctx(client: ApiClient, primary_account: UserAccount):
    def _create(prefix: str = "vault") -> VaultContext:
        acct = primary_account
        envelope = make_key_envelope(1)
        resp = assert_status(
            client.request(
                "POST",
                "/vaults",
                {"name": f"Vault-{ulid()[:8]}", "key_envelope": envelope},
                token=acct.access_token,
            ),
            201,
            msg="create test vault",
        )
        vid = resp.body["id"]
        blob = b"\x01" + os.urandom(199)
        blob_hash = sha256_hex(blob)
        assert_status(
            client.request("PUT", f"/vaults/{vid}/blobs/{blob_hash}", token=acct.access_token, raw=blob),
            201,
            msg="upload fixture blob",
        )
        return VaultContext(
            account=acct,
            vault_id=vid,
            envelope=envelope,
            blob=blob,
            blob_hash=blob_hash,
        )

    return _create


@pytest.fixture(scope="session")
def replay_prep(client: ApiClient, primary_account: UserAccount) -> dict[str, Any]:
    """Pre-rotate three refresh tokens once at session start so replay tests
    can verify post-grace-window revocation without paying 3 x 3.5s of serial sleep.
    """
    # 1. Native refresh replay session (separate device login on primary_account).
    nat_login = assert_status(
        client.request("POST", "/auth/login", {**primary_account.reg_payload, "device_id": "dev_" + ulid()}),
        200,
        msg="login for native replay test",
    )
    nat_old_refresh = nat_login.body["refresh_token"]
    r_nat = assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": nat_old_refresh}),
        200,
        msg="pre-rotate native refresh token",
    )

    # 2. WebSocket refresh replay session (separate device login + dedicated vault).
    ws_login = assert_status(
        client.request("POST", "/auth/login", {**primary_account.reg_payload, "device_id": "dev_" + ulid()}),
        200,
        msg="login for WS replay test",
    )
    ws_old_refresh = ws_login.body["refresh_token"]
    ws_vault = assert_status(
        client.request(
            "POST",
            "/vaults",
            {"name": f"ReplayWS-{ulid()[:8]}", "key_envelope": make_key_envelope(1)},
            token=ws_login.body["access_token"],
        ),
        201,
        msg="create vault for WS replay test",
    )
    r_ws = assert_status(
        client.request("POST", "/auth/refresh", {"refresh_token": ws_old_refresh}),
        200,
        msg="pre-rotate WS refresh token",
    )

    # 3. Web cookie replay session.
    web_payload = {
        "email": unique_email("replay-web"),
        "password": "LoginPassword123!",
        "turnstile_token": "dev-bypass",
        "device_id": "dev_" + ulid(),
        "device_name": "Chrome on Windows",
        "platform": "web",
    }
    web_reg = assert_status(
        client.request("POST", "/auth/register", web_payload),
        201,
        msg="register web user for replay test",
    )
    web_old_refresh = web_reg.cookies["refresh_token"]
    web_rot = assert_status(
        client.request(
            "POST",
            "/auth/refresh",
            {},
            cookies={"refresh_token": web_old_refresh},
            with_origin=True,
        ),
        200,
        msg="pre-rotate web refresh cookie",
    )

    rotated_at = time.monotonic()
    return {
        "rotated_at": rotated_at,
        "native": {
            "old_refresh": nat_old_refresh,
            "new_refresh": r_nat.body["refresh_token"],
        },
        "ws": {
            "vault_id": ws_vault.body["id"],
            "old_refresh": ws_old_refresh,
            "access_token": r_ws.body["access_token"],
        },
        "web": {
            "payload": web_payload,
            "reg_resp": web_reg,
            "rot_resp": web_rot,
            "old_refresh": web_old_refresh,
            "new_refresh": web_rot.cookies["refresh_token"],
            "new_access": web_rot.cookies["access_token"],
        },
    }
