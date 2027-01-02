# Deployment guide

Self-hosting rsync-server on your own Cloudflare account. Everything runs
on Workers + D1 + R2 + Durable Objects; there is no server to maintain.

## Prerequisites

- A Cloudflare account (Workers Paid plan recommended: Durable Objects
  with SQLite storage and R2 are used; check current plan limits).
- Node.js 22+ and Wrangler 4 (`npm install -g wrangler@4` or `npx wrangler`).
- Rust with the `wasm32-unknown-unknown` target and `worker-build` 0.10.0
  (only needed to build from source; release zips ship a prebuilt worker).
- `wrangler login` completed.

## 1. Create the Cloudflare resources

```bash
wrangler d1 create sync-db
# copy the printed database_id into wrangler.jsonc (d1_databases[0].database_id)
wrangler r2 bucket create sync-blobs
wrangler d1 migrations apply sync-db --remote
```

## 2. Create a Turnstile widget

In the Cloudflare dashboard → Turnstile → Add widget. Add every hostname
the service will be reached on (your `*.workers.dev` subdomain and/or your
custom domain). You get two keys:

- **Site key** (public): rendered in the dashboard and native clients.
- **Secret key** (private): used by the worker to verify tokens.

## 3. Configure secrets and vars

```bash
wrangler secret put JWT_SECRET        # random string, at least 32 chars
wrangler secret put TURNSTILE_SECRET  # Turnstile secret key
```

In `wrangler.jsonc` `vars`, set `TURNSTILE_SITE_KEY` to the site key so
native clients can fetch it from `GET /api/v1/config` at runtime.

> Secrets must never be placed in `wrangler.jsonc` `vars`: a same-named var
> overrides the production secret on deploy. The worker fails closed when
> `JWT_SECRET` is missing/short or `TURNSTILE_SECRET` is unset.

Optional email verification / password reset (Resend or Brevo):
without it, registration works immediately and no mail is sent. To
enable, verify your sending domain with one provider and set its key
(if both keys are set, Resend is used). Brevo accepts free public
domains (e.g. dpdns.org subdomains) that Resend rejects:

```bash
wrangler secret put RESEND_API_KEY   # or: wrangler secret put BREVO_API_KEY
# and set EMAIL_FROM in wrangler.jsonc vars, e.g. "rsync <noreply@example.com>"
# (the sender domain must be verified with the provider)
```

With email enabled, registration returns `verification_required` and the
account must click the emailed link before logging in.

## 4. Build and deploy

From source:

```bash
cd web && npm ci && VITE_TURNSTILE_SITE_KEY=<site key> npm run build && cd ..
wrangler deploy
```

The dashboard is built into `public/` and served as Workers Static Assets
with SPA fallback; `/api/*` always runs the worker first. Building the
dashboard with `VITE_TURNSTILE_SITE_KEY` embeds the site key at build
time; if omitted, the dashboard falls back to fetching
`turnstile_site_key` from `GET /api/v1/config` at runtime (so setting
the `TURNSTILE_SITE_KEY` Worker var keeps login working).

## 5. Domain

By default the worker is reachable at
`https://rsync-server.<your-subdomain>.workers.dev`, so no custom domain
is required. If you bind a custom domain (Workers → your worker →
Settings → Domains & Routes) and put WAF or rate-limit rules on it, add
`"workers_dev": false` to `wrangler.jsonc` and redeploy so the default
URL cannot bypass those rules. Remember to add the custom hostname to
the Turnstile widget.

## Configuration reference

| Name | Kind | Required | Meaning |
| --- | --- | --- | --- |
| `JWT_SECRET` | secret | yes | HS256 signing key, ≥32 chars. Rotating it invalidates all access/sync tokens (sessions survive via refresh). |
| `TURNSTILE_SECRET` | secret | yes | Turnstile secret key. |
| `TURNSTILE_SITE_KEY` | var | required for native clients | Public site key served by `GET /api/v1/config`; without it native clients cannot render the Turnstile widget. |
| `RESEND_API_KEY` | secret | optional | Enables email verification + password reset via Resend (with `EMAIL_FROM`). Takes precedence over Brevo. |
| `BREVO_API_KEY` | secret | optional | Enables email verification + password reset via Brevo (with `EMAIL_FROM`). Accepts free public domains Resend rejects. |
| `EMAIL_FROM` | var | optional | Sender for verification/reset mail. |
| `PUBLIC_BASE_URL` | var | optional | Canonical public origin (e.g. `https://sync.example.com`) used to build verification and password-reset email links instead of the incoming request `Host` header. Recommended whenever a custom domain is bound. |
| `ALLOW_REGISTRATION` | var | optional | `false` closes sign-ups (existing accounts still log in). Default open. |
| `ALLOWED_EMAILS` | var | optional | Comma-separated allowlist: only these addresses may register, and they skip email verification. Unset = no restriction. |
| `SYNC_TOKEN_TTL_SECONDS` | var | no (120) | WebSocket sync-token lifetime, clamped 30..3600. |
| `SOCKET_AUTH_SECONDS` | var | no (900) | WebSocket re-authentication interval, clamped 60..86400. |
| `DEFAULT_RETENTION_DAYS` | var | no (30) | Default version-history retention (days) for new vaults. Deleted files in the recycle bin do not auto-expire; only non-current versions older than this (or beyond max_versions) are pruned, and a deleted file's last content version is always kept. |
| `DEFAULT_MAX_VERSIONS_PER_FILE` | var | no (30) | Default version cap for new vaults. |
| `ADMIN_TOKEN` | secret | optional | Enables `/api/v1/admin/*` (stats, user quota/disable, metadata export). Unset = endpoints return 404. |
| `ALLOW_DEV_BYPASS` | `.dev.vars` only | never in production | Accepts any non-empty Turnstile token locally. |

Structured event logs (GC, quota, rate limits, refresh replay) are
retained in Workers Logs via the `observability` block in
`wrangler.jsonc`.

## Admin API and backup

Set the `ADMIN_TOKEN` secret to enable deployer-only endpoints
(`Authorization: Bearer <ADMIN_TOKEN>`):

- `GET /api/v1/admin/stats` — user/vault/session counts and total usage.
- `GET /api/v1/admin/users` — accounts with quota and usage.
- `PATCH /api/v1/admin/users/:userId` — `{quota_bytes, disabled}`;
  disabling revokes all sessions and blocks login/refresh.
- `GET /api/v1/admin/export?after_user_id=<usr_...>&limit=1..500` —
  paginated D1 metadata dump as JSON (default `limit=100`; returns
  `has_more`, `next_after_user_id`, `users`, `vaults`, `sessions`).
  Includes password hashes and wrapped key envelopes; store it like a
  secret. Ciphertext blobs live in R2 and are not included.

`GET /api/v1/health` (no auth) returns `{status, db, version}` for
uptime monitoring.

Backup recipe: schedule `GET /api/v1/admin/export` (or
`wrangler d1 export sync-db --remote`) plus an R2 bucket sync
(e.g. `rclone sync` against the R2 S3 endpoint). Restore = apply
migrations to a fresh D1, import the dump, sync blobs back, redeploy
with the same `JWT_SECRET` if you want existing sessions to survive.

## Upgrading

```bash
git pull
wrangler d1 migrations apply sync-db --remote   # apply any new migrations first
cd web && npm ci && VITE_TURNSTILE_SITE_KEY=<site key> npm run build && cd ..
wrangler deploy
```

Always apply migrations before deploying code that expects them.
Migration `0002` adds a partial unique index on active vault names; if
duplicate active names exist it will fail — rename duplicates first.

## GitHub releases

Release builds inject the dashboard site key from the
`TURNSTILE_SITE_KEY` repository variable (Settings → Secrets and
variables → Actions → Variables) and fail if it is unset, so a release
can never ship a dashboard without Turnstile. Each release publishes a
zip plus a `.sha256` checksum file; verify before deploying.

## Troubleshooting

- **Login page says Turnstile is not configured**: neither
  `VITE_TURNSTILE_SITE_KEY` (build-time) nor the `TURNSTILE_SITE_KEY`
  Worker var (runtime `/api/v1/config` fallback) is set.
- **Register/login returns 500**: check `JWT_SECRET` (≥32 chars) and
  `TURNSTILE_SECRET` are set as secrets, not vars.
- **Turnstile verification always fails**: the hostname is not listed
  on the widget, or site/secret keys come from different widgets.
- **Clients cannot render Turnstile**: set the `TURNSTILE_SITE_KEY`
  var and check `GET /api/v1/config` returns it.
- **Verification emails never arrive**: provider key/`EMAIL_FROM`
  unset, or the sender domain is not verified with the provider.
