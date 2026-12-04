# Security Policy

## Safe Usage Guidelines

- Never commit `.env` files, private keys, or live tokens to version control.
- Always run `./ops/security-scan.sh` before pushing changes.
- Use short-lived, single-use invite tokens and share them only over private channels.
- Apply least-privilege access policies (see `docs/tailscale-acl-example.json`) when onboarding external devices.

## Reporting a Vulnerability

If you discover a security issue, please report it privately to the repository maintainer instead of opening a public issue.
