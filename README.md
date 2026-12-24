# VaultMCP

A zero-knowledge password vault built for AI agents.

Passwords are encrypted on your device with your master password and
stored as a single encrypted file in your own Google Drive
(`appDataFolder`). An AI agent never sees your passwords: it can list
login metadata and request a fill, you approve each use, and the
credential travels over a protected channel straight to the browser
performing the sign-in — in your browser or in the agent's cloud
browser.

## Why

Existing vaults assume a human at a browser, and agent platforms
typically allow only one saved login per site. VaultMCP supports
multiple logins per site (e.g. three utility accounts on one portal),
keeps the encrypted vault in the user's own Google account, and makes
per-use approval and audit first-class.

## Status

Design phase. Scope and technology agreed; implementation has not
started. See the issue tracker for the plan.
See [docs/security/threat-model.md](docs/security/threat-model.md) for the threat model, trust boundaries, and no-recovery policy.

## Design principles

- Zero-knowledge: Google stores ciphertext only; the master password
  never leaves the unlock session, and the derived key lives only in
  memory during an approved session.
- Agents get metadata and fill results, never secret values.
- Every fill requires explicit user approval; every use is audited
  and revocable per agent and per login.
- No browser extension required: the MCP server is the primary
  interface, with a minimal web/PWA for vault management.
