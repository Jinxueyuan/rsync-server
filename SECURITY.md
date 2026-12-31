# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security vulnerabilities.
Report privately via GitHub Security Advisories
(repository → Security → Report a vulnerability) or by email to the
maintainer listed on the GitHub profile.

Include: affected version/commit, impact, and reproduction steps.
You will get an acknowledgement within a few days; please allow time
for a fix before public disclosure.

## Scope notes

- The server is zero-knowledge for file content and paths; operational
  metadata (email, vault names, device names, sizes, timing) is visible
  to the deployer by design — see README.
- Self-hosters are responsible for their Cloudflare account security,
  secrets (`JWT_SECRET`, `TURNSTILE_SECRET`, `ADMIN_TOKEN`,
  `RESEND_API_KEY`), and keeping migrations applied.
