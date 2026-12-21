# Plan: VaultMCP (issue #1)

Agreed Dec 20, 2026 — scope, then technology, then name.
No browser extension; AI-agent integration is the priority.

## Scope

Zero-knowledge password vault for AI agents, encrypted in the
user's Google Drive. Multiple logins per site, per-use approval,
agent never sees secret values, works in the user's browser and in
the agent's cloud browser. Motivating case: three Naturgy accounts
on one portal.

Out of scope v1: family sharing, passkeys, TOTP, extension.

## Technology

- MCP server: `list_logins` (metadata only), `request_fill`.
- Per-use approval before decryption; protected credential channel
  to the signing-in browser; agent receives only the result.
- Rust -> WebAssembly crypto core: Argon2id + XChaCha20-Poly1305.
- Google Drive `appDataFolder`, versioned vault + history.
- Minimal web/PWA for vault management; OAuth scope `drive.appdata`.
- Audit log; revocation per agent and per login.

## Phases

### Phase 1 — Threat model and crypto design
- Document adversaries (agent, Google, network, device theft,
  malicious site requesting fills), trust boundaries, and the
  no-recovery decision for a forgotten master password.
- Vault format spec: header, KDF parameters, item schema,
  versioning, concurrent-edit conflict strategy.
- Security review of the design before any real password is stored.

### Phase 2 — Vault core and Drive sync
- Rust/WASM core: create, unlock, add/edit/delete login, generator.
- Drive `appDataFolder` read/write with version history.
- Crypto vector tests, corrupted-vault and conflict tests.

### Phase 3 — Management web/PWA
- Google OAuth (minimum scope), unlock with master password,
  login CRUD with labels, search, encrypted export/import.

### Phase 4 — MCP server and approval flow
- `list_logins` metadata-only; `request_fill` with user approval
  (agent, site, account shown), protected delivery to browser
  sign-in, result-only response to the agent.
- Audit log; per-agent and per-login revocation.

### Phase 5 — Real-world trial
- Three Naturgy accounts end to end, in the user's browser and in
  a cloud browser; fill rejected/accepted paths; lockout and
  session-expiry behavior.
