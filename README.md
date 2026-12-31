# rsync-server

Rust + Cloudflare Workers (`workers-rs`) server for the **rsync** zero-knowledge realtime file sync system: HTTPS REST API, WebSocket realtime channel, SQLite-backed Durable Object coordinator, D1 metadata, R2 ciphertext blob storage, and a Vite/React capacity dashboard hosted as Workers Static Assets.

## Components

| Path | Description |
| --- | --- |
| `src/lib.rs` | Worker entry point and route dispatch |
| `src/auth.rs` | PBKDF2-SHA256 (Web Crypto), HS256 JWT, refresh-token rotation, Turnstile, cookie/Bearer auth |
| `src/handlers.rs` | Auth, dashboard, vault key envelope, blob streaming proxy, sync-token and CSRF rules |
| `src/coordinator.rs` | `SyncCoordinator` Durable Object: SQLite schema, commits, coalescing, restore, purge, `alarm()` GC, WebSocket Hibernation |
| `migrations/0001_init.sql` | D1 global schema (`users`, `sessions`, `refresh_token_history`, `vaults`) |
| `web/` | Vite 6 + React 19 + TypeScript + Tailwind CSS capacity dashboard |
| `public/` | Built dashboard assets served by Workers Static Assets (SPA fallback) |
| `scripts/integration_test.py` | End-to-end REST + WebSocket smoke test for local wrangler dev |

## API surface

All endpoints are mounted under `/api/v1`:

- **Auth**: `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh` (rotation + reuse detection), `POST /auth/logout`, `GET /auth/sessions`, `DELETE /auth/sessions/:id`
- **Vaults / dashboard**: `GET /dashboard/vaults`, `POST /vaults`, `GET /vaults/:id/key-envelope`, `PATCH /vaults/:id`, `DELETE /vaults/:id`, `POST /vaults/:id/sync-token`
- **Blobs**: `POST /vaults/:id/blobs/missing`, `PUT /vaults/:id/blobs/:sha256` (direct to R2, 2,097,193 bytes max), `GET /vaults/:id/blobs/:sha256` (180s DO lease + immutable cache header)
- **Sync**: `POST /vaults/:id/commits`, `GET /vaults/:id/changes`
- **History**: `GET /vaults/:id/files/:fileId/versions`, `GET /vaults/:id/deleted`, `POST /vaults/:id/files/:fileId/restore`, `POST /vaults/:id/history/purge`, `GET /vaults/:id/history/purge-status`
- **WebSocket**: `wss://<host>/api/v1/vaults/:vaultId/ws` with `Sec-WebSocket-Protocol: sync.v1, sync.auth.<sync_token>`

Protocol details follow `docs/Realtime File Sync Protocol.md` and architecture decisions follow `docs/Realtime File Sync Architecture.md`.

## Local development

Requirements: Rust with `wasm32-unknown-unknown`, Node.js 20+, Wrangler 4, `worker-build`.

```bash
# 1. Apply D1 migrations to local SQLite (wrangler state under .wrangler/)
wrangler d1 migrations apply sync-db --local

# 2. Build the dashboard into public/
cd web && npm install && npm run build && cd ..

# 3. Build worker bundle (wasm-bindgen CLI required; or use wrangler's build command)
cargo install worker-build --locked
WASM_BINDGEN_BIN=wasm-bindgen worker-build --release

# 4. Run local server (http://127.0.0.1:8787)
WASM_BINDGEN_BIN=wasm-bindgen wrangler dev --port 8787 --ip 127.0.0.1

# 5. In another terminal: REST + WebSocket integration test
uv run --no-project --with websockets python scripts/integration_test.py
```

Secrets are never read from `wrangler.jsonc` `vars` (a same-named var would override the production secret on deploy). For local development create `.dev.vars` (git-ignored):

```
JWT_SECRET=<random string, at least 32 characters>
ALLOW_DEV_BYPASS=1
```

`ALLOW_DEV_BYPASS=1` accepts any non-empty `turnstile_token` locally; never set it in production. The worker fails closed when `JWT_SECRET` is missing/short or `TURNSTILE_SECRET` is unset without the bypass. In production set both via `wrangler secret put`, and build the dashboard with `VITE_TURNSTILE_SITE_KEY=<site key>` so the Turnstile widget is rendered.

> Tip: if GitHub release downloads are blocked in your environment, install the `wasm-bindgen` CLI matching `Cargo.lock` (or point `WASM_BINDGEN_BIN` at an existing `wasm-bindgen` binary). `wasm-opt` is disabled in `Cargo.toml` metadata so `worker-build` works offline after compilation.

## Production deployment

```bash
wrangler d1 create sync-db          # replace database_id in wrangler.jsonc
wrangler r2 bucket create sync-blobs
wrangler d1 migrations apply sync-db --remote
wrangler secret put JWT_SECRET
wrangler secret put TURNSTILE_SECRET
cd web && VITE_TURNSTILE_SITE_KEY=<site key> npm run build && cd ..
wrangler deploy
```

The worker serves the built dashboard from `public/` with SPA fallback for `/register`, `/login`, `/dashboard`, `/settings/sessions`; `/api/*` always runs the worker first.

By default the worker is reachable at its `*.workers.dev` URL, so self-hosters without a custom domain can deploy zero-config. If you bind a custom domain and put WAF or rate-limit rules on it, add `"workers_dev": false` to `wrangler.jsonc` and redeploy so the default URL cannot bypass those rules. GitHub release builds read the Turnstile site key from the `TURNSTILE_SITE_KEY` repository variable (Settings → Secrets and variables → Actions → Variables) and fail if it is unset.

## Security and protocol implementation notes

- **Zero-knowledge E2EE (content and paths)**: the server stores only base64url AEAD ciphertexts, blind path hashes, and wrapped Vault keys; it never sees plaintext or the E2EE passphrase. It does see operational metadata: account email, vault names, device names/platforms, file/version counts, ciphertext sizes, and sync activity timing.
- **Auth tokens**: HS256 access tokens (900s) stored in `Authorization: Bearer` for terminals or `HttpOnly; Secure; SameSite=Lax` cookies for the web dashboard; 32-byte refresh tokens stored as SHA-256 hashes in D1. Rotated token hashes are retained so replay revokes the whole session.
- **Commit protocol**: optimistic locking on `base_revision`, active `path_hash` uniqueness, 409 `missing_blobs` validation, Append-Only `file_versions`, 5-minute same-device write coalescing, monotonic changelog cursor, and WebSocket `cursor_advanced` broadcast to other devices.
- **Durable Object coordinator**: one SQLite-backed DO per vault (`id_from_name(vaultId)`), WebSocket Hibernation with exact-byte edge auto-response for the 30s heartbeat, 840s re-authentication check, 5s debounced stats writeback to D1, and detached-alarm GC.
- **Two-phase cleanup**: purge deletes metadata/references synchronously (`202 Accepted`, `gc_scheduled`), then `alarm()` batch-deletes up to 100 R2 objects per run after the 120s orphan grace period and with active download leases respected. Automatic retention pruning runs at most hourly from `alarm()` using each vault's `retention_days` / `max_versions`.
- **Dashboard**: one D1 `SELECT` for `/dashboard/vaults`, zero `R2.list()` calls, zero DO wakeups; capacity bar warns at 80% and alerts at 95%.

## License

[AGPL-3.0](LICENSE)
