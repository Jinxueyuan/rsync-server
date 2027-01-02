# rsync-server

Rust + Cloudflare Workers (`workers-rs`) server for the **rsync** zero-knowledge realtime file sync system: HTTPS REST API, WebSocket realtime channel, SQLite-backed Durable Object coordinator, D1 metadata, R2 ciphertext blob storage, and a Vite/React capacity dashboard hosted as Workers Static Assets.

The server stores only AEAD ciphertexts, blind path hashes, and wrapped Vault keys; it never sees plaintext or the E2EE passphrase. It does see operational metadata: account email, vault names, device names/platforms, file/version counts, ciphertext sizes, and sync activity timing.

## Deploy

Self-host on your own Cloudflare account — no custom domain required
(the default `*.workers.dev` URL works). Full walkthrough, configuration
reference, upgrades, and troubleshooting: **[docs/deployment.md](docs/deployment.md)**.

```bash
wrangler d1 create sync-db            # put database_id into wrangler.jsonc
wrangler r2 bucket create sync-blobs
wrangler d1 migrations apply sync-db --remote
wrangler secret put JWT_SECRET        # random, at least 32 chars
wrangler secret put TURNSTILE_SECRET
# also set TURNSTILE_SITE_KEY in wrangler.jsonc vars (native clients fetch it from /api/v1/config)
cd web && npm ci && VITE_TURNSTILE_SITE_KEY=<site key> npm run build && cd ..
wrangler deploy
```

## Components

| Path | Description |
| --- | --- |
| `src/lib.rs` | Worker entry point and route dispatch |
| `src/auth.rs` | PBKDF2-SHA256, HS256 JWT, refresh-token rotation, Turnstile, cookie/Bearer auth |
| `src/handlers/` | Auth (incl. email verification/reset), dashboard, vault key envelope, blob proxy |
| `src/coordinator/` | `SyncCoordinator` Durable Object: commits, coalescing, restore, purge, `alarm()` GC, WebSocket Hibernation |
| `migrations/` | D1 schema migrations |
| `web/` | Vite + React + TypeScript + Tailwind CSS capacity dashboard |
| `public/` | Built dashboard assets (Workers Static Assets, SPA fallback) |
| `tests/integration/` | End-to-end REST + WebSocket pytest suite |

## API surface

All endpoints are mounted under `/api/v1`:

- **Config**: `GET /config` (public Turnstile site key, email-verification flag)
- **Auth**: `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh` (rotation + reuse detection), `POST /auth/step-up`, `POST /auth/logout`, `GET /auth/sessions`, `DELETE /auth/sessions/:id`, email verification and password reset endpoints
- **Vaults / dashboard**: `GET /dashboard/vaults`, `POST /vaults`, `GET|PUT /vaults/:id/key-envelope`, `PATCH /vaults/:id`, `DELETE /vaults/:id`, `POST /vaults/:id/sync-token`
- **Blobs**: `POST /vaults/:id/blobs/missing`, `PUT /vaults/:id/blobs/:sha256`, `GET /vaults/:id/blobs/:sha256`
- **Sync**: `POST /vaults/:id/commits`, `GET /vaults/:id/changes`
- **History**: `GET /vaults/:id/files/:fileId/versions`, `GET /vaults/:id/deleted`, `POST /vaults/:id/files/:fileId/restore`, `POST /vaults/:id/history/purge`, `GET /vaults/:id/history/purge-status`
- **WebSocket**: `wss://<host>/api/v1/vaults/:vaultId/ws` with `Sec-WebSocket-Protocol: sync.v1, sync.auth.<sync_token>`

Protocol details: `docs/Realtime File Sync Protocol.md`; architecture:
`docs/Realtime File Sync Architecture.md`.

## Local development

Requirements: Rust with `wasm32-unknown-unknown`, Node.js 22+, Wrangler 4, `worker-build` 0.10.0.

```bash
wrangler d1 migrations apply sync-db --local
cd web && npm install && npm run build && cd ..
cargo install worker-build --locked --version 0.10.0
worker-build --release
wrangler dev --port 8787 --ip 127.0.0.1
# in another terminal:
uv run --no-project --with pytest --with websockets pytest tests/integration -v
```

For local development create `.dev.vars` (git-ignored):

```
JWT_SECRET=<random string, at least 32 characters>
ALLOW_DEV_BYPASS=1
```

`ALLOW_DEV_BYPASS=1` accepts any non-empty `turnstile_token` locally; never set it in production.

## License

[AGPL-3.0](LICENSE)
