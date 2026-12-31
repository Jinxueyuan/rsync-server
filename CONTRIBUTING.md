# Contributing

Thanks for your interest. This project is AGPL-3.0; by contributing you
agree your contributions are licensed under the same terms.

## Development setup

See "Local development" in the README. In short: Rust +
`wasm32-unknown-unknown`, Node.js 22+, Wrangler 4, `worker-build` 0.10.0.

## Before opening a PR

CI runs on every push and PR; make sure locally:

```bash
cargo fmt --check
cargo clippy --target wasm32-unknown-unknown --all-targets --locked -- -D warnings
cargo test --lib
cd web && npm run build && cd ..   # public/ must stay in sync with web/src
```

Plus the integration test against local wrangler dev
(`scripts/integration_test.py`, see README).

## Guidelines

- Protocol changes must update `docs/Realtime File Sync Protocol.md`
  in the same PR, and consider client compatibility explicitly.
- Keep zero-configuration self-hosting working (e.g. the default
  `*.workers.dev` URL); hardening that removes a default must be an
  opt-in deployer choice documented in `docs/deployment.md`.
- Never commit secrets. Local secrets go in `.dev.vars` (git-ignored).
- Security issues: see SECURITY.md, not public issues.
