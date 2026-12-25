# Protected Credential Delivery Protocol (v1)

| Field | Value |
| --- | --- |
| Status | Draft — Phase 1 Design Specification |
| Issue | `#4` (Parent `#1`) |
| Protocol version | `1` |
| Companion documents | [Threat Model](../security/threat-model.md) (`docs/security/threat-model.md`), [Vault Format v1](../specs/vault-format-v1.md) (`docs/specs/vault-format-v1.md`) |

> **Note:** Companion documents listed above live in parallel Phase 1 pull requests and are referenced here by path. This specification defines the MCP tool contract, user approval protocol, and protected credential delivery channel without duplicating threat-model policy or vault binary/cryptographic internals.

## 1. Goals, Scope, and Guarantees

This specification defines how an AI agent requests credential use, how the user explicitly approves each use, and how the VaultMCP broker delivers credentials directly into a target browser session without a browser extension and without exposing secret values to the agent.

### 1.1 Normative Language

The keywords **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** carry their RFC 2119 / RFC 8174 meanings.

### 1.2 Core Design Guarantees

| Guarantee | Strength | Boundary |
| --- | --- | --- |
| Agent secret blindness on MCP channel | **Hard guarantee** | Enforced by strict allowlisted schemas, fixed-template error messages, and out-of-band delivery. No password, secret fragment, or credential-bearing payload ever traverses MCP. |
| Ciphertext-only cloud storage | **Hard guarantee** | Drive (`appDataFolder`) stores only ciphertext as specified in `docs/specs/vault-format-v1.md`. |
| Per-use explicit approval | **Hard guarantee** | Decryption MUST NOT occur until a single-use, cryptographically bound user approval is verified. No silent fills or persistent blanket auto-approve exist in v1. |
| No browser extension required | **Hard guarantee** | Both delivery topologies use authenticated browser control protocols (CDP / WebDriver BiDi) or provider-isolated execution endpoints managed by the broker. |
| Browser-level secret isolation | **Defense-in-depth** | On local browsers and properly isolated cloud browsers, the agent cannot read credentials during or after fill. On cloud providers lacking strict isolation, residual exposure risk exists (Section 7.2). |

### 1.3 Out of Scope (v1)

- Browser extensions or OS-level autofill providers.
- Solving CAPTCHAs, WebAuthn/FIDO2 challenges, or SMS/TOTP/push second factors.
- Native non-web desktop application credential injection.
- Persistent per-agent or per-origin auto-approval policies.

## 2. Architecture Overview and Trust Boundaries

| Component | Trust Level | Role & Constraints |
| --- | --- | --- |
| AI Agent | Untrusted | Calls `list_logins` and `request_fill` over MCP. May be prompt-injected or compromised. Supplies `intent_summary` (untrusted display text only). |
| MCP Server | Broker frontend | Validates requests against JSON Schemas, enforces agent identity/revocation and rate limits, forwards requests to the broker, returns allowlisted responses only. Holds no vault key. |
| VaultMCP Broker | Trusted (local) | Holds unlocked vault key in memory only during active session, manages approval UI and HMAC binding key, verifies browser state, decrypts credentials post-approval, performs DOM injection, zeroizes buffers, writes audit logs. |
| Approval UI | Trusted (user-facing) | Local user-controlled surface outside the agent transcript. Displays verified metadata plus untrusted `intent_summary`. |
| Local Browser (Topology A) | Trusted host, untrusted page | Renders potentially malicious or redirected web content. Broker attaches over an authenticated control channel inaccessible to the agent. |
| Cloud Browser (Topology B) | Conditionally trusted | Remote browser environment. Must pass a fail-closed capability handshake proving fill-time isolation before the broker executes cloud fills. |

## 3. MCP Tool Interface Contract

All MCP tool inputs and outputs are JSON objects conforming to JSON Schema Draft 2020-12. Unknown properties **MUST** be rejected (`"additionalProperties": false` on every object).

The MCP layer **MUST** pass an authenticated caller identity (`agent_id` and agent display name, bound to the registered MCP session) out of band to the broker. The agent **MUST NOT** self-assert `agent_id` in tool arguments.

**Agent authentication, token storage, and revocation precedence:**

- **Bearer-token enrollment:** Each enrolled agent receives a unique 256-bit token generated from an OS CSPRNG. The plaintext token **MUST** be displayed to the user exactly once at enrollment and **MUST NOT** be stored, logged, or re-retrieved by the broker thereafter.
- **Hashed verifier storage:** The local broker credential store **MUST** persist only `(agent_id, salt, SHA-256(salt || token), status_cache)` — using a unique 16-byte per-agent CSPRNG `salt` and the raw 32-byte `token` — and **MUST NEVER** store plaintext bearer tokens. Token verification **MUST** compare digests in constant time.
- **Terminal revocation:** Consistent with `docs/specs/vault-format-v1.md`, `"revoked"` is permanently terminal for a given `agent_id` in v1; re-enrollment after revocation **MUST** generate a fresh UUIDv4 `agent_id` and a new 256-bit bearer token.
- **Fail-closed evaluation precedence (before `vault_locked`):** On every MCP call (`list_logins` and `request_fill`), the broker **MUST** authenticate the bearer token and check the local revocation cache (`status_cache`) **before** checking `vault_locked` or revealing any vault state:
  1. Unknown `agent_id` or failed bearer-token verification **MUST** return `agent_not_registered` (even when the vault is locked).
  2. Locally revoked `agent_id` (`status_cache == "revoked"`) **MUST** return `agent_revoked` (even when the vault is locked, without waiting for unlock or sync).
  3. Only after authentication and local revocation succeed **MAY** the broker inspect vault lock state (`vault_locked`) and, when unlocked, cross-check the authoritative `agents[]` list (cancelling any in-flight approvals or flows immediately if revoked).

### 3.1 `list_logins` Request Schema

Returns non-secret metadata for eligible web logins the calling agent is permitted to see, optionally filtered by `origin`, `query`, or `tag`. Items are excluded when `deleted == true`, `agent_access.enabled == false`, the calling `agent_id` is in `deny_agents`, `allow_agents` is non-empty and the calling `agent_id` is not in it, or `origins` is empty (non-web entries cannot be filled over HTTPS).

Origin regex patterns in Sections 3.1–3.4 are syntactic pre-filters only; the WHATWG URL parsing and canonicalization rules in Section 4 are normative. The canonical `tags` rule across this specification and `docs/specs/vault-format-v1.md` is at most 16 items, each 1–32 characters matching `^[a-z0-9][a-z0-9._-]*$`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vaultmcp:schema:v1:list_logins.request",
  "title": "list_logins Request",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "origin": {
      "type": "string",
      "maxLength": 2048,
      "pattern": "^https://[^\\s/@?#\\\\]+(?::[0-9]{1,5})?$",
      "description": "Optional exact HTTPS origin filter (scheme://host[:port])."
    },
    "query": {
      "type": "string",
      "minLength": 1,
      "maxLength": 128,
      "description": "Optional case-insensitive substring match against label, account_identifier, or tags."
    },
    "tag": {
      "type": "string",
      "minLength": 1,
      "maxLength": 32,
      "pattern": "^[a-z0-9][a-z0-9._-]*$",
      "description": "Optional exact tag filter."
    }
  }
}
```

### 3.2 `list_logins` Success Response Schema

Only eligible web logins are returned under strict least-privilege visibility: the broker **MUST** exclude any vault item where `deleted == true`, `agent_access.enabled == false`, the calling `agent_id` is in `deny_agents`, `allow_agents` is non-empty and the calling `agent_id` is not in it, or `origins` is empty (non-web entries cannot be filled over HTTPS, preserving `origins` `minItems: 1`).

The metadata allowlist per login item is **exactly** `(id, label, origins, account_identifier, tags)`. No password, OTP seed, recovery code, note, custom field, revision metadata, or ciphertext field may appear. Returned entries in `logins` **MUST** be sorted deterministically by `id` (`login_id`) ascending so capping at `maxItems: 500` is stable. When more eligible logins exist than returned, `truncated` **MUST** be `true` (cursor pagination is deferred as a future extension, not v1).

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vaultmcp:schema:v1:list_logins.response",
  "title": "list_logins Success Response",
  "type": "object",
  "additionalProperties": false,
  "required": ["logins", "truncated"],
  "properties": {
    "truncated": {
      "type": "boolean",
      "description": "True when more eligible logins exist than the returned items (capped at maxItems: 500)."
    },
    "logins": {
      "type": "array",
      "maxItems": 500,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": [
          "id",
          "label",
          "origins",
          "account_identifier",
          "tags"
        ],
        "properties": {
          "id": {
            "type": "string",
            "format": "uuid",
            "description": "Opaque login identifier."
          },
          "label": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "description": "Human-readable name, e.g. 'Utility Portal - Home'."
          },
          "origins": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "uniqueItems": true,
            "items": {
              "type": "string",
              "maxLength": 2048,
              "pattern": "^https://[^\\s/@?#\\\\]+(?::[0-9]{1,5})?$"
            },
            "description": "Exact HTTPS origins allowed for fill."
          },
          "account_identifier": {
            "type": "string",
            "maxLength": 256,
            "description": "Username, email, or customer identifier shown for disambiguation."
          },
          "tags": {
            "type": "array",
            "maxItems": 16,
            "uniqueItems": true,
            "items": {
              "type": "string",
              "minLength": 1,
              "maxLength": 32,
              "pattern": "^[a-z0-9][a-z0-9._-]*$"
            }
          }
        }
      }
    }
  }
}
```

On failure (for example `agent_not_registered`, `agent_revoked`, `vault_locked`, `rate_limited`, `invalid_request`, `internal_error`), `list_logins` returns the shared error object defined in Section 3.5.

### 3.3 `request_fill` Request Schema

The agent **MUST NOT** be able to supply CSS/XPath selectors, scripts, JavaScript expressions, field values, keystroke sequences, cookies, HTTP headers, or arbitrary navigation URLs to execute. The broker validates `target_url` against the login's allowed `origins` **before** displaying an approval prompt.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vaultmcp:schema:v1:request_fill.request",
  "title": "request_fill Request",
  "type": "object",
  "additionalProperties": false,
  "required": ["login_id", "target_url", "browser_target", "intent_summary"],
  "properties": {
    "login_id": {
      "type": "string",
      "format": "uuid",
      "description": "Opaque login identifier obtained from list_logins."
    },
    "target_url": {
      "type": "string",
      "minLength": 8,
      "maxLength": 2048,
      "pattern": "^https://[^\\s/@?#\\\\]+(?::[0-9]{1,5})?(?:[/?#][^\\s]*)?$",
      "description": "Intended HTTPS sign-in URL. Validated against login origins before approval; query/fragment are stripped for display and never echoed in errors."
    },
    "browser_target": {
      "type": "string",
      "enum": ["local_browser", "cloud_browser"],
      "description": "Delivery topology."
    },
    "intent_summary": {
      "type": "string",
      "minLength": 1,
      "maxLength": 200,
      "description": "Agent-supplied reason shown to the user clearly labeled as untrusted. Never used for authorization decisions."
    },
    "submit_mode": {
      "type": "string",
      "enum": ["fill_only", "atomic_fill_and_submit"],
      "description": "Optional submit behavior. Defaults to atomic_fill_and_submit for cloud_browser (required in v1) and fill_only for local_browser."
    }
  },
  "if": {
    "properties": {
      "browser_target": { "const": "cloud_browser" }
    },
    "required": ["browser_target"]
  },
  "then": {
    "properties": {
      "submit_mode": { "const": "atomic_fill_and_submit" }
    }
  }
}
```

### 3.4 `request_fill` Result Schema

Result-only response. `filled_origin` contains strictly `scheme://host[:port]` (no path, query string, or fragment). No field may carry secret values, DOM excerpts, page titles, selectors, or step values.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vaultmcp:schema:v1:request_fill.result",
  "title": "request_fill Result",
  "oneOf": [
    {
      "type": "object",
      "additionalProperties": false,
      "required": ["status", "request_id", "filled_origin", "error_code"],
      "properties": {
        "status": {
          "type": "string",
          "const": "filled"
        },
        "request_id": {
          "type": "string",
          "format": "uuid"
        },
        "filled_origin": {
          "type": "string",
          "maxLength": 2048,
          "pattern": "^https://[^\\s/@?#\\\\]+(?::[0-9]{1,5})?$"
        },
        "error_code": {
          "type": "null"
        }
      }
    },
    {
      "type": "object",
      "additionalProperties": false,
      "required": ["status", "request_id", "filled_origin", "error_code", "error"],
      "properties": {
        "status": {
          "type": "string",
          "enum": ["denied", "failed"]
        },
        "request_id": {
          "type": ["string", "null"],
          "format": "uuid"
        },
        "filled_origin": {
          "type": "null"
        },
        "error_code": {
          "type": "string",
          "enum": [
            "vault_locked",
            "agent_revoked",
            "agent_not_registered",
            "login_not_found",
            "origin_not_allowed",
            "origin_mismatch",
            "approval_denied",
            "approval_timeout",
            "approval_invalid",
            "browser_unavailable",
            "capability_check_failed",
            "form_not_found",
            "ambiguous_form",
            "challenge_required",
            "step_timeout",
            "fill_failed",
            "submit_failed",
            "rate_limited",
            "invalid_request",
            "internal_error"
          ]
        },
        "error": {
          "$ref": "urn:vaultmcp:schema:v1:error"
        }
      },
      "if": {
        "properties": {
          "status": { "const": "denied" }
        },
        "required": ["status"]
      },
      "then": {
        "properties": {
          "error_code": {
            "enum": ["approval_denied", "approval_timeout"]
          }
        }
      },
      "else": {
        "properties": {
          "error_code": {
            "not": {
              "enum": ["approval_denied", "approval_timeout"]
            }
          }
        }
      }
    }
  ]
}
```

When `status` is `"denied"` or `"failed"`, runtime validators **MUST** enforce `error_code === error.code` (JSON Schema Draft 2020-12 cannot express cross-field equality). `approval_denied` and `approval_timeout` **MUST** pair exclusively with `status: "denied"`; all other terminal errors **MUST** pair exclusively with `status: "failed"`.

### 3.5 Shared Error Object Schema

> **Normative Error Safety Rule:** Error payloads **MUST NEVER** contain credentials, secret substrings, usernames or account identifiers beyond what `list_logins` already exposes, DOM excerpts, selectors, attribute names, page titles, stack traces, internal filesystem paths, or URLs containing paths, query strings, or fragments. There is **no** free-text `detail` field capable of echoing page or runtime content. The `message` field **MUST** be selected verbatim from the fixed static template table in Section 3.6 keyed solely by `code`, with zero string interpolation.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "urn:vaultmcp:schema:v1:error",
  "title": "Shared Error Object",
  "type": "object",
  "additionalProperties": false,
  "required": ["code", "message", "retryable"],
  "properties": {
    "code": {
      "type": "string",
      "enum": [
        "vault_locked",
        "agent_revoked",
        "agent_not_registered",
        "login_not_found",
        "origin_not_allowed",
        "origin_mismatch",
        "approval_denied",
        "approval_timeout",
        "approval_invalid",
        "browser_unavailable",
        "capability_check_failed",
        "form_not_found",
        "ambiguous_form",
        "challenge_required",
        "step_timeout",
        "fill_failed",
        "submit_failed",
        "rate_limited",
        "invalid_request",
        "internal_error"
      ]
    },
    "message": {
      "type": "string",
      "minLength": 1,
      "maxLength": 160,
      "description": "Fixed static template string associated with code; never interpolated with dynamic data."
    },
    "retryable": {
      "type": "boolean"
    },
    "retry_after_seconds": {
      "type": "integer",
      "minimum": 1,
      "maximum": 3600,
      "description": "Optional backoff hint, permitted only for rate_limited."
    }
  },
  "if": {
    "properties": {
      "code": { "const": "rate_limited" }
    },
    "required": ["code"]
  },
  "else": {
    "not": {
      "required": ["retry_after_seconds"]
    }
  }
}
```

### 3.6 Terminal Error Code Registry

| Code | Fixed `message` Template | When It Occurs | What the Agent Learns | Retry? |
| --- | --- | --- | --- | --- |
| `vault_locked` | `"Vault is locked; user unlock is required."` | No active unlocked session key in broker memory (checked only after agent authentication and local revocation pass). | Vault is unavailable until the user unlocks it. | Yes, after user unlocks. |
| `agent_revoked` | `"Calling agent has been revoked."` | Registered `agent_id` is marked revoked (checked locally before `vault_locked`; permanently terminal per `agent_id` in v1 — re-enrollment requires a fresh UUIDv4 `agent_id`). | This agent cannot access VaultMCP. | No. |
| `agent_not_registered` | `"Calling agent is not registered."` | MCP session identity is unknown to broker or bearer token failed constant-time verification (checked before `vault_locked`). | Agent lacks enrollment. | No. |
| `login_not_found` | `"Requested login was not found."` | `login_id` does not exist, is tombstoned, has `agent_access.enabled == false`, is denied to this agent (`deny_agents` or excluded by non-empty `allow_agents`), or is non-web (`origins` empty). | No usable login matches `login_id`. | No (call `list_logins`). |
| `origin_not_allowed` | `"Target URL origin is not allowed for this login."` | Pre-approval check (or live re-check at approval completion / `PASSWORD_STEP`): normalized origin of `target_url` (or bound `exact_origin`) is not in login's exact `origins` allowlist, or scheme is not `https`. | Target URL is rejected; no approval prompt shown or pending approval aborted. | Only with an allowed login/origin. |
| `origin_mismatch` | `"Browser origin did not match the approved origin."` | Injection-time check: browser top-level origin, frame ancestor origin, `document.baseURI` origin, or resolved form owner `action` / associated submit control `formaction` origin (including detached `form="<id>"` controls, or nonexistent/ambiguous `form` ID) differs from the approved `exact_origin`. | Navigation, redirect, or cross-origin form blocked the fill. | Only after user is on the legitimate page. |
| `approval_denied` | `"User denied the credential fill request."` | User explicitly clicked Deny (`status: "denied"`). | Request was declined; cooldown starts. | No immediate retry (respect cooldown). |
| `approval_timeout` | `"Approval request expired before a decision was made."` | 60-second approval TTL elapsed without decision (`status: "denied"`). | Prompt expired with no approval. | Yes, only if still needed and user is available. |
| `approval_invalid` | `"Approval binding could not be verified."` | HMAC mismatch, expired/replayed nonce, or `browser_session_id` / `isolation_mode` / binding-tuple change at injection. | Broker aborted without decrypting or filling. | Yes, as a fresh request if state changed legitimately. |
| `browser_unavailable` | `"Target browser session is unavailable."` | No active browser tab/session reachable over the broker control channel. | Browser is closed or unreachable. | Yes, once browser is ready. |
| `capability_check_failed` | `"Cloud browser failed required isolation checks."` | Cloud provider capability handshake failed, signing key was unpinned/invalid, descriptor or exclusive fill lock expired or mismatched its bound digest/`isolation_mode`, or `agent_channels_suspended` was not `true` in either cloud isolation mode. | Cloud fill refused (fail closed); no silent downgrade. | No, until provider configuration is fixed. |
| `form_not_found` | `"Sign-in form could not be identified on the page."` | No eligible visible identifier or password input found (including closed shadow DOM). | Page structure is unsupported or not a login page. | No immediate retry; hand off to user. |
| `ambiguous_form` | `"Multiple candidate sign-in fields were detected."` | More than one eligible password field (or ambiguous competing forms) found. | Broker refused to guess which field to fill. | No; hand off to user. |
| `challenge_required` | `"User verification challenge encountered; manual action required."` | CAPTCHA, WebAuthn, SMS/TOTP, or push 2FA detected during sign-in. | Automated flow aborted; user must complete challenge. | No; wait for user. |
| `step_timeout` | `"Sign-in step exceeded its allowed timeout."` | A multi-step transition or page load did not complete within its step limit. | Flow timed out without revealing entered values. | Yes, once network/site stabilizes. |
| `fill_failed` | `"Credential injection failed."` | DOM write, browser event dispatch, or pre-write `input.type === "password"` re-check failed after passing origin checks. | Fill did not succeed; buffers zeroized. | Optional single retry after user check. |
| `submit_failed` | `"Form submission failed after injection."` | Submit trigger failed or post-submit state could not be confirmed; password field cleared where possible. | Credentials may have been entered; do not blindly resubmit. | No; ask user to verify. |
| `rate_limited` | `"Request rate limit or approval cooldown active."` | Per-agent limit, denial cooldown, or pending-approval cap exceeded. | Caller must wait `retry_after_seconds`. | Yes, after backoff. |
| `invalid_request` | `"Request did not conform to the tool schema."` | Schema validation failed (extra properties, bad scheme, cloud `fill_only`, oversized string). | Client sent malformed arguments. | Only after fixing arguments. |
| `internal_error` | `"An internal broker error occurred."` | Unexpected broker fault; fail closed. | Operation did not complete; no internal details exposed. | Optional limited retry. |

## 4. Origin Validation and URL Normalization Rules

Before displaying an approval prompt and again before injecting credentials, the broker **MUST** canonicalize URLs strictly using WHATWG URL parsing rules (after rejecting raw backslashes `\` prior to parsing so normalization cannot mask authority confusion):

1. **HTTPS only:** Scheme **MUST** be `https`. Reject `http:`, `javascript:`, `data:`, `blob:`, `file:`, `about:`, `chrome:`, and custom schemes unconditionally in v1 — including loopback hosts (`http://localhost`, `http://127.0.0.1`, `http://[::1]`). There is no `http://` development exception for credential origins in v1 (distinct from the loopback broker-to-browser control transport in Section 7.1). HTTP downgrade is never permitted.
2. **No userinfo or backslashes:** Reject any URL containing `username` or `password` components (`https://portal.example.com@attacker.example/`) and reject any URL containing a raw backslash (`\`) in the scheme/authority (before the path, query, or fragment delimiter).
3. **Host canonicalization:** Lowercase ASCII host, reject empty hosts, convert internationalized domain names to Punycode using **non-transitional** UTS #46 / IDNA2008 processing, and reject trailing-dot FQDNs (e.g., `https://example.com.`) unconditionally.
4. **Port canonicalization:** Strip default port `:443`. Non-default ports (e.g. `:8443`) are part of the origin and must match verbatim.
5. **Exact origin comparison:** Compare the tuple `(scheme, normalized_host, effective_port)` for byte-for-byte equality against each entry in the login's `origins` allowlist.
   - **No** wildcard matching (`*.example.com`).
   - **No** suffix or eTLD+1 matching (`https://portal-billing.example`, `https://evil.portal.example.com`, and `https://sub.portal.example.com` all fail to match `https://portal.example.com`).
6. **Origin-only fields vs. `target_url`:** Origin fields (`list_logins.request.origin`, `origins[]`, and `filled_origin`) **MUST** reject paths, query strings, and fragments in addition to userinfo and backslashes. For `request_fill.request.target_url`, query strings and fragments are discarded before approval display and audit logging; only the canonical origin (`scheme://host[:port]`) is bound by approval and returned in `filled_origin`.

## 5. Per-Use Approval Protocol and Cryptographic Binding

### 5.1 Approval Prompt Fields

Before any credential decryption occurs, the broker **MUST** render the following exact fields on a trusted, out-of-transcript approval UI:

| Field | Source | Display & Integrity Requirement |
| --- | --- | --- |
| Requesting agent | Broker registry | Both human-readable agent name and `agent_id`. |
| Target origin | Verified `target_url` & browser tab | Full origin with **scheme** and **eTLD+1** visually highlighted (e.g., **`https://`**`portal.`**`example.com`**) using the Public Suffix List. |
| Login identity | Vault metadata | Exact `label` (e.g., `"Utility Portal - Home"`) and `account_identifier` (plus `login_id` as secondary text). |
| Browser target | Request + broker probe | `local_browser` or `cloud_browser`, plus isolation mode for cloud (`pre-handoff isolated` vs. `atomic fallback`). |
| Intent summary | Agent-supplied | Plain text (HTML/ANSI/control/bidi-override characters stripped), length-capped at 200 chars, displayed inside a distinct container explicitly labeled **"Agent-provided (untrusted)"**. |
| Countdown TTL | Broker monotonic clock | Live seconds remaining from 60 down to 0; button disabled when expired. |
| Actions | User input only | Explicit **Approve** and **Deny** controls. Default focus **MUST NOT** sit on Approve; Enter/Space held before prompt focus **MUST NOT** trigger approval. |

### 5.2 Interaction Rules and TTL Rationale

- **No silent fills:** Every `request_fill` invocation requires a fresh user decision.
- **No blanket auto-approve in v1:** Persistent approvals across requests, agents, or origins are prohibited.
- **Single-use approval:** Each approval authorizes at most one fill attempt and is invalidated immediately upon consumption, failure, or expiration.
- **TTL = 60 seconds:** Chosen as the balance between usability and exposure. It gives a human enough time to switch focus, inspect the highlighted scheme/eTLD+1, verify which account (e.g., `"Utility Portal - Home"` vs. `"Utility Portal - Office"`) is requested, and decide, while keeping the window short enough to reduce stale-tab hijack risk, lingering approval prompts, and automation stalls.

### 5.3 Cryptographic Binding Mechanism

The broker binds each approval decision to the exact execution context so neither an agent nor a racing page can swap parameters between approval and injection:

1. At broker startup (or vault unlock), the broker generates a 256-bit ephemeral secret key `K_approval` from an OS CSPRNG, held strictly in broker memory and wiped on vault lock or process exit.
2. After pre-approval origin validation and browser session resolution, the broker constructs an immutable pending-approval snapshot containing:
   - `version`: `"1"`
   - `request_id`: 128-bit CSPRNG UUIDv4 generated by the broker (never agent-supplied)
   - `approval_nonce`: 256-bit CSPRNG random bytes
   - `agent_id`: authenticated caller identity
   - `login_id`: requested UUID
   - `exact_origin`: canonical `scheme://host[:port]`
   - `browser_session_id`: opaque session identifier obtained directly from the broker-to-browser control channel
   - `browser_target`: `local_browser` or `cloud_browser`
   - `isolation_mode`: `"local_cdp_bidi" | "pre_handoff_isolated" | "atomic_fill_and_submit"`
   - `submit_mode`: resolved effective mode
   - `capability_descriptor_sha256`: SHA-256 hex digest of the canonical signed capability descriptor for `cloud_browser` (`null` for `local_browser`)
   - `lock_token_sha256`: SHA-256 hex digest of the active exclusive fill-lock token for `cloud_browser` when acquired pre-prompt (`null` for `local_browser`, or when post-approval lock acquisition is used per Section 7.2)
   - `issued_at`, `expires_at`: monotonic + UTC epoch timestamps (`expires_at - issued_at <= 60s`)
3. At **prompt creation** (before rendering the UI, not lazily on click), the broker freezes the displayed snapshot and computes:
   ```text
   binding_payload = canonical_json({
     version, request_id, approval_nonce, agent_id, login_id,
     exact_origin, browser_session_id, browser_target, isolation_mode,
     submit_mode, capability_descriptor_sha256, lock_token_sha256,
     issued_at, expires_at
   })
   approval_mac = HMAC-SHA256(K_approval, "VaultMCP-Approval-v1\x00" || binding_payload)
   ```
   Computing `approval_mac` over the immutable displayed snapshot ensures async mutation of the pending record cannot be signed silently when the user clicks **Approve**. (Length-prefixed or RFC 8785 JCS canonicalization **MUST** be used to prevent field-boundary ambiguity.)
4. Upon user **Approve**, immediately before decryption, and again immediately before DOM injection, the broker:
   - Re-verifies live authorization state: (a) `agent_id` is authenticated and not revoked in the local kill-switch store (`agent_not_registered` / `agent_revoked` otherwise, checked before `vault_locked`); (b) the vault is still unlocked (`vault_locked` otherwise); (c) `agent_id` is not revoked in `agents[]` (`agent_revoked` otherwise); (d) `login_id` still exists and is not tombstoned (`login_not_found` otherwise); (e) `item.agent_access` still evaluates to `ELIGIBLE` for `agent_id` per `docs/specs/vault-format-v1.md` §5.4 (`login_not_found` otherwise, matching the collapsed error contract in Section 3.6); and (f) `exact_origin` is still present in `item.origins` (`origin_not_allowed` otherwise).
   - Re-reads `exact_origin`, `browser_session_id`, and `isolation_mode` directly from the browser control channel (and for `cloud_browser`, re-verifies `capability_descriptor_sha256`, `lock_token_sha256`, and live exclusive-lock liveness/unexpired lease per Section 7.2).
   - Recomputes `expected_mac` using the live values and compares with `approval_mac` in constant time.
   - Checks `now <= expires_at` using a monotonic clock.
   - Atomically removes `approval_nonce` from the in-memory pending table (compare-and-delete under mutex) on consumption and inserts a digest of it into a bounded replay cache until `expires_at`. Replay prevention relies on atomic compare-and-delete from the pending table; eviction from the bounded replay cache does not reopen replay.
5. If any check fails, the approval is invalidated, **no decryption** (or immediate zeroization if already on a later step) occurs, and the broker returns `vault_locked`, `agent_revoked`, `login_not_found`, or `origin_not_allowed` (for live authorization failures), `origin_mismatch` (for origin drift), `capability_check_failed` (for cloud `isolation_mode`, `capability_descriptor_sha256`, `lock_token_sha256`, or lock-liveness failure), or `approval_invalid` (for nonce/session/MAC/expiry failure).
6. **In-flight cancellation:** Any agent revocation, login revocation/deletion, `origins` removal, or vault lock event **MUST** immediately cancel all matching pending-approval records, dismiss their UI prompts, wipe any pending transient state, and terminate in-flight multi-step flows before `PASSWORD_STEP` decryption.

### 5.4 Decryption Timing

The vault entry's secret payload **MUST NOT** be decrypted until:
1. Pre-approval origin validation passed.
2. User approval succeeded and `approval_mac` verified (including `isolation_mode`, and for `cloud_browser`, `capability_descriptor_sha256`, `lock_token_sha256`, and active lock liveness).
3. For single-step forms: the browser origin, frame chain, form owner/`action`, and target input fields are verified.
4. For multi-step forms: the `PASSWORD_STEP` state is actually reached (Section 8).
5. Live vault-unlocked, agent-active, login-eligible, and `exact_origin ∈ item.origins` checks passed immediately before decryption.

## 6. TOCTOU Prevention and Fill-Time Security Guardrails

Between approval display and DOM write, the page may navigate, redirect, swap frames, or rewrite form targets. The broker enforces these checks atomically at injection time:

1. **Authoritative origin read:** Query the browser control channel directly for the active top-level frame's security origin (`frameTree.frame.securityOrigin` / `window.location.origin` via trusted CDP/BiDi channel). Never trust agent-supplied URLs or cached pre-approval state.
2. **Mid-approval navigation/redirect:** If the live origin differs from `exact_origin`, abort with `origin_mismatch`.
3. **Form `action` origin validation:** Resolve the input's **associated form owner** via the HTML form-association algorithm (`input.form`, honoring the `form="..."` attribute even when detached or nested inside a different `<form>`). Check the associated form's `action` attribute **and every associated submit control's** `formaction` (including external controls referencing that form via `form="<id>"`) against `document.baseURI` using WHATWG URL parsing. An empty `action` resolves to the document URL. Verify that `document.baseURI` itself has origin `exact_origin` (guarding against `<base href>` hijacks) and that every resolved submission URL has origin equal to `exact_origin`. If a password input has `form="..."` pointing to a nonexistent or ambiguous form ID, or if any candidate submit control's resolved `formaction` leaves `exact_origin`, abort with `origin_mismatch`.
4. **No cross-origin iframes:** Candidate inputs **MUST** reside in the top-level document, or in a nested frame where **every** ancestor frame up to the root has exact origin `exact_origin`. Any cross-origin frame in the chain causes abort with `origin_mismatch`.
5. **No HTTP downgrade:** Re-verify `https` scheme on both document origin and resolved form `action` origin.
6. **Subdomain confusion:** Exact tuple match only (Section 4). A redirect from `https://portal.example.com` to `https://login.portal.example.com` fails unless `https://login.portal.example.com` is in the login's allowlist **and** was the approved origin.
7. **Post-check injection window:** Immediately before assigning the password value (and again before triggering submit), atomically re-verify: `exact_origin`, HTTPS scheme, full ancestor frame chain, `document.baseURI` origin, resolved form `action` / associated submit controls' `formaction` origin, and `input.type === "password"` (abort with `fill_failed` if unmasked or replaced, or `origin_mismatch` if origin/frame/form-action drifted).

## 7. Delivery Topologies (No Browser Extension)

### 7.1 Topology A — User's Local Browser

In Topology A, the VaultMCP broker connects directly to the user's local browser over an authenticated CDP or WebDriver BiDi channel. No browser extension is installed.

- **Broker-to-browser authentication:**
  - Prefer a Unix domain socket created with mode `0600` (with peer-credential verification such as `SO_PEERCRED` where supported) or a loopback-only endpoint (`127.0.0.1` / `[::1]`, never `0.0.0.0`).
  - Authenticate every control connection using a per-launch random 256-bit bearer token passed exclusively from the launcher/broker to the browser process (or capability URL stored only in broker memory).
  - Refuse unauthenticated debugging ports and refuse remote/non-loopback listeners.
- **Isolating the agent from the control channel:**
  - The MCP server exposes only `list_logins` and `request_fill`; it never forwards CDP/BiDi commands or endpoint coordinates.
  - The debugging port, socket path, and bearer token **MUST NOT** appear in agent prompts, tool responses, logs, or agent environment variables.
  - OS-level process/user or container isolation separates the agent process from the broker and browser debugging socket. *(Residual risk: if a user runs an unconstrained agent directly as the same OS user with full filesystem/process access on the host, the agent could bypass MCP boundaries at the OS layer — documented in `docs/security/threat-model.md`.)*
- **Safe injection mechanics:**
  - Execute discovery and injection scripts inside an **isolated world / sandbox realm** (e.g., CDP `Page.createIsolatedWorld` or WebDriver BiDi sandbox realm) so page-modified JS globals/prototypes (such as `Object.getOwnPropertyDescriptor`, the `HTMLInputElement.prototype` value setter, or `EventTarget.prototype.dispatchEvent`) cannot hook the native setter invocation. *(Note: DOM event listeners for `input`/`change`/`submit` registered by page JavaScript on the target node remain an inherent browser-level surface once a credential enters a web page.)*
  - Pass credential values as bound JSON parameters to an ephemeral function invocation (e.g., CDP `Runtime.callFunctionOn` with `arguments` inside the isolated world), **never** interpolated into JavaScript source strings.
  - Set the input value via the native property setter (`HTMLInputElement.prototype` value setter) and dispatch standard `input` and `change` events. Suppress exception message echoing back to the MCP layer.
  - Disable console/stack/protocol payload logging inside the broker's CDP/BiDi client.
  - After fill (and optional submit), zeroize broker buffers and clear any transient JS parameter references.

```mermaid
sequenceDiagram
    participant Agent as "AI Agent (MCP Client)"
    participant MCP as "MCP Server"
    participant Broker as "VaultMCP Broker"
    participant UI as "Approval UI (Trusted)"
    participant Browser as "Local Browser (CDP/BiDi)"

    Agent->>MCP: request_fill(login_id, target_url, "local_browser", intent_summary)
    MCP->>Broker: Forward request + authenticated agent_id
    Broker->>Broker: Verify bearer token & local revocation (before vault_locked), then vault unlocked, login eligible, rate limits
    Broker->>Broker: Normalize target_url & exact-match login origins
    alt Origin invalid or HTTP
        Broker-->>MCP: error(origin_not_allowed)
        MCP-->>Agent: Fixed-template error
    end
    Broker->>Browser: Authenticated CDP/BiDi: read session_id + top-level origin
    Broker->>Broker: Freeze displayed snapshot & compute approval_mac (HMAC-SHA256)
    Broker->>UI: Show agent, highlighted origin, label/acct, untrusted intent, 60s TTL
    Note over Broker,UI: Revocation, origins removal, or vault lock cancels prompt immediately
    UI-->>Broker: User Approve (immutable snapshot + single-use nonce)
    Broker->>Broker: Re-check vault unlocked, agent active, login eligible, origin in item.origins
    Broker->>Browser: Re-read session_id, origin, baseURI, frame chain, form owner/action, input.type
    alt Live auth, origin, session, HMAC, or nonce failure
        Broker-->>MCP: error(vault_locked / agent_revoked / login_not_found / origin_not_allowed / origin_mismatch / approval_invalid)
        MCP-->>Agent: Fixed-template error
    end
    Broker->>Broker: Discover inputs in isolated world (multi-step state machine if needed)
    Broker->>Broker: Re-check live auth & origin; decrypt password only at PASSWORD_STEP
    Broker->>Browser: Re-verify pre-write guards; inject in isolated world (+ optional submit)
    Broker->>Broker: Zeroize buffers & write secret-free audit log
    Broker-->>MCP: result(status="filled", request_id, filled_origin)
    MCP-->>Agent: result(status="filled", request_id, filled_origin, error_code=null)
```

### 7.2 Topology B — Agent's Cloud Browser

Cloud browsers present a higher risk than local browsers because the agent often interacts with the same remote browser session. Protocol-level agent secret blindness remains a **hard guarantee** on the MCP channel, while browser-level isolation is defense-in-depth subject to the provider's actual capabilities.

#### Operating Modes

1. **Pre-handoff sign-in isolation (preferred):**
   - The broker acquires an exclusive fill lease on the remote session *before* the agent is granted browser control (or while the provider strictly suspends all agent channels).
   - While isolated, the broker navigates/executes the multi-step sign-in, injects credentials, submits, and confirms that navigation has completed and no password input remains in the DOM (clearing transient value buffers on the page before release).
   - Only then does the provider hand browser control (without the sign-in request's network history) to the agent.
2. **Atomic fill-and-submit with origin pinning (fallback):**
   - When true pre-handoff isolation is unavailable during an already-active session, the broker executes a single provider-side atomic operation: pin `exact_origin`, fill identifier + password, trigger submit, wait up to the post-submit settle timeout for navigation / password-field removal, and overwrite the password field value with `""` in a `finally` block if navigation stalls.
   - `submit_mode` **MUST** be `atomic_fill_and_submit` for `cloud_browser` in v1.
   - **Residual risk statement:** In atomic fallback mode, if the cloud environment permits concurrent agent JS execution, CDP/BiDi attachment, screenshot/video streaming, DOM snapshots, or network/HAR capture during the fill window, a compromised or prompt-injected agent could potentially observe the keystrokes, DOM value, or submitted HTTP POST body. Even when agent control channels are suspended during the fill window, pre-planted page scripts (`MutationObserver`, `input`/`submit` listeners, or monkey-patched `fetch`/`XMLHttpRequest`/`FormData`) installed earlier in an active agent session can persist and capture submitted credentials. Prefer `pre_handoff_isolated` on a fresh detached context wherever supported. Atomic fallback is accepted only when the user approves a prompt visibly marked as `cloud_browser (atomic fallback)`; if agent channels cannot be suspended, the fill MUST be refused (`capability_check_failed`).

#### Deployment Assumptions (Requirements to Verify With Providers)

> **Important:** The items below are **requirements to verify** against candidate cloud browser providers, not assertions that any specific provider currently supports them.

| Category | Requirement | Mode |
| --- | --- | --- |
| **Broker MUST receive** | TLS-authenticated (preferably mTLS) broker-only control endpoint with short-lived scoped credentials. | Both |
| **Broker MUST receive** | Authoritative attestation of `browser_session_id`, top-level `securityOrigin`, and frame ancestry from the control plane. | Both |
| **Broker MUST receive** | Execution channel that disables request/argument/payload logging, crash-dump argument capture, and session-replay recording for broker calls. | Both |
| **Broker MUST receive** | Exclusive fill lock that suspends all agent control handles for the duration of the fill/submit cycle (with bounded expiry and lock acknowledgement token). | Both (required in pre-handoff and atomic fallback alike; no unsuspended override) |
| **Broker MUST receive** | Server-side atomic primitive pinning origin + fill + submit + DOM wipe on failure. | Atomic fallback |
| **Agent MUST NOT have during fill** | CDP / WebDriver BiDi attach, target inspection, or protocol event streams. | Both (enforced by provider) |
| **Agent MUST NOT have during fill** | JavaScript evaluation, injected preload scripts, or console output access. | Both |
| **Agent MUST NOT have during fill** | Screenshots, screencasts, VNC/video frames, DOM snapshots, or accessibility trees. | Both |
| **Agent MUST NOT have during fill** | Network/HAR/proxy logs or request-body capture of the sign-in `POST`, plus post-fill purge of captured sign-in request bodies. | Both |
| **Agent MUST NOT have during fill** | Export of raw form-state or autofill cache containing the submitted password. | Both |

#### Fail-Closed Capability Handshake

Before displaying approval for any `cloud_browser` fill, the broker **MUST** perform a capability handshake over TLS against the provider control endpoint:

1. Broker sends a fresh random `challenge_nonce` and requested `browser_session_id` to the provider's capability endpoint.
2. Provider returns a signed capability descriptor signed with **Ed25519** (or an explicitly configured asymmetric signature algorithm) and tagged with `key_id`, listing: `session_id`, `challenge_nonce`, `isolation_mode` (`pre_handoff_isolated` | `atomic_fill_and_submit`), `agent_channels_suspended` (boolean), `payload_logging_disabled` (boolean), `origin_pinning_supported` (boolean), and `expires_at`.
   - **Key pinning and rotation:** Signature verification **MUST** use out-of-band pinned provider verification keys — unpinned trust-on-first-use (TOFU) signing keys **MUST** be rejected. Key rotation uses an overlapping pinned key set keyed by `key_id` with explicit validity/expiration timestamps and revocation of retired keys; any unknown, expired, or revoked `key_id` fails closed with `capability_check_failed`.
3. Broker verifies:
   - Signature valid under a pinned key, `challenge_nonce` matches, `session_id` matches, and descriptor is unexpired.
   - `payload_logging_disabled === true` and `origin_pinning_supported === true`.
   - `agent_channels_suspended === true` for `pre_handoff_isolated`.
   - For `atomic_fill_and_submit` fallback: the user's explicit policy allows atomic fallback, the approval UI prominently labels the residual-risk mode, **and** `agent_channels_suspended === true` during the atomic fill window. There is no unsuspended override: if agent channels cannot be suspended, the broker MUST refuse the fill with `capability_check_failed`.
   - The broker computes `capability_descriptor_sha256` (SHA-256 of the canonical signed descriptor) and binds it together with `isolation_mode` into the approval `binding_payload` (Section 5.3).
4. **Exclusive fill lock and liveness:** The broker **SHOULD** prefer acquiring the exclusive fill lock *after* user approval where the provider supports post-approval lock acquisition (so idle 60-second prompts cannot stall active cloud sessions). In that case, `lock_token_sha256` is `null` in the pre-approval binding and the post-approval lock acknowledgement **MUST** bind to the same `request_id`, `session_id`, and `isolation_mode`. When a lock is acquired before approval display, its `lock_token_sha256` is included in `binding_payload` and `approval_mac`. In **both** designs, the broker **MUST** re-verify lock liveness, unexpired lease, matching `lock_token_sha256`, `isolation_mode`, and `capability_descriptor_sha256` immediately before decryption and injection; expired, lost, or mismatched locks fail closed with `capability_check_failed`.
5. **Fail closed:** If any check fails, times out, returns an unknown schema, or indicates downgrade/missing isolation, the broker **MUST** refuse the cloud fill with `capability_check_failed` and **MUST NOT** degrade silently to an unisolated session.

```mermaid
sequenceDiagram
    participant Agent as "AI Agent (No Fill Access)"
    participant MCP as "MCP Server"
    participant Broker as "VaultMCP Broker"
    participant UI as "Approval UI (Trusted)"
    participant Cloud as "Cloud Browser Control Plane"

    Agent->>MCP: request_fill(login_id, target_url, "cloud_browser", intent_summary)
    MCP->>Broker: Forward request + authenticated agent_id
    Broker->>Broker: Verify bearer token & local revocation (before vault_locked), then vault unlocked, login eligible, rate limits, exact origin
    Broker->>Cloud: mTLS capability handshake (challenge_nonce, session_id)
    Cloud-->>Broker: Ed25519-signed capability descriptor (key_id, isolation_mode, expires_at)
    alt Signature unpinned/invalid, handshake fails, or required isolation missing
        Broker-->>MCP: error(capability_check_failed)
        MCP-->>Agent: Fixed-template error
    end
    Broker->>Broker: Check agent_channels_suspended === true (both cloud modes, no override)
    Broker->>Broker: Freeze snapshot & compute approval_mac (binds isolation_mode + capability_descriptor_sha256)
    Broker->>UI: Show agent, highlighted origin, label/acct, cloud mode/risk banner, untrusted intent, 60s TTL
    Note over Broker,UI: Revocation, origins removal, or vault lock cancels prompt immediately
    UI-->>Broker: User Approve (immutable snapshot + single-use nonce)
    Broker->>Cloud: Acquire exclusive fill lock post-approval (or verify pre-acquired lock_token_sha256)
    Cloud-->>Broker: Lock ack (lock_token, expires_at, session_id, isolation_mode, origin, frame chain)
    Broker->>Broker: Re-verify live auth, MAC, isolation_mode, capability digest & lock liveness/expiry
    Broker->>Cloud: Re-verify origin, baseURI, frame chain, form owner/action, input.type
    Note over Broker,Cloud: Agent has no CDP, JS, screenshot, DOM, or network access during fill (pre-planted script risk noted)
    Broker->>Broker: Re-check live auth & lock liveness; decrypt password only at PASSWORD_STEP
    Broker->>Cloud: Atomic inject in isolated world + submit (no payload logging)
    Cloud-->>Broker: Navigation complete & password input absent (or cleared)
    Broker->>Broker: Zeroize buffers & write secret-free audit log
    Broker->>Cloud: Purge sign-in network log & release lock to agent
    Broker-->>MCP: result(status="filled", request_id, filled_origin)
    MCP-->>Agent: result(status="filled", request_id, filled_origin, error_code=null)
```

## 8. Multi-Step Sign-In State Machine

Many utility and enterprise portals split sign-in across multiple pages or steps (for example, `portal.example.com` prompting for an email or customer ID, optionally offering an account-selection step, then prompting for a password).

```mermaid
stateDiagram-v2
    [*] --> DISCOVER_STEP: "Approval verified"
    DISCOVER_STEP --> CHALLENGE_DETECTED: "CAPTCHA / 2FA / WebAuthn detected"
    DISCOVER_STEP --> IDENTIFIER_STEP: "Identifier input only"
    DISCOVER_STEP --> ACCOUNT_SELECTION_STEP: "Account picker matches login"
    DISCOVER_STEP --> PASSWORD_STEP: "Password input visible (single or step 2)"
    DISCOVER_STEP --> ABORT: "origin_mismatch / form_not_found / ambiguous_form"

    IDENTIFIER_STEP --> WAIT_TRANSITION: "Fill account_identifier & advance"
    ACCOUNT_SELECTION_STEP --> WAIT_TRANSITION: "Select matching account_identifier"
    WAIT_TRANSITION --> DISCOVER_STEP: "DOM settled & origin re-verified"
    WAIT_TRANSITION --> ABORT: "step_timeout / origin_mismatch"

    PASSWORD_STEP --> DECRYPT_AND_FILL: "Re-verify origin, frames, form action"
    DECRYPT_AND_FILL --> SUBMIT_AND_SETTLE: "Inject password (single-use)"
    SUBMIT_AND_SETTLE --> CHALLENGE_DETECTED: "Post-submit 2FA / CAPTCHA detected"
    SUBMIT_AND_SETTLE --> COMPLETE: "Navigation done & password input absent"
    SUBMIT_AND_SETTLE --> ABORT: "submit_failed / step_timeout"

    CHALLENGE_DETECTED --> ABORT: "Zeroize & return challenge_required"
    COMPLETE --> [*]
    ABORT --> [*]
```

### 8.1 Step Recognition and Security Invariants

| Step | Recognition Signals | Secret Decrypted? |
| --- | --- | --- |
| `IDENTIFIER_STEP` | Visible `autocomplete="username"` or `autocomplete="email"` (or unambiguous text/email input paired with a Next/Continue submit button) and **no** visible password input. | **No** (uses metadata `account_identifier`). |
| `ACCOUNT_SELECTION_STEP` | List/grid of selectable account items where exactly one entry matches `account_identifier`. If zero or multiple match, abort with `ambiguous_form`. | **No**. |
| `PASSWORD_STEP` | Exactly one eligible visible `autocomplete="current-password"` or `input[type="password"]` (Section 9). If an identifier input is also present and empty on a single-step form, fill `account_identifier` first. | **Yes — only now**, after re-verifying live vault-lock, agent/login revocation, `exact_origin ∈ item.origins`, frames, form owner/`action`, and (for cloud) lock liveness and binding digests. |
| `CHALLENGE_DETECTED` | Known CAPTCHA widget frames/containers, `autocomplete="one-time-code"`, WebAuthn API invocation/prompt, or visible OTP/verification-code input. | **Zeroize immediately**; abort with `challenge_required` and hand back to user. |
| `COMPLETE` | Post-submit navigation finished (or DOM updated) and no password input remains. In `local_browser` with `fill_only`, completes after password injection without submit. | Zeroized. |

- **Origin re-verified at every transition:** Every transition into `DISCOVER_STEP`, `WAIT_TRANSITION`, `PASSWORD_STEP`, and `SUBMIT_AND_SETTLE` re-checks top-level origin and frame ancestry against the approved `exact_origin`. A cross-origin redirect to an unapproved identity provider aborts with `origin_mismatch`. Re-verify live vault-lock, agent/login revocation, and `exact_origin ∈ item.origins` immediately before decrypting at `PASSWORD_STEP`.
- **Non-leaking failure reporting:** If a multi-step flow fails at step 2, the MCP response returns only the fixed-template error code (e.g., `step_timeout`, `challenge_required`, `form_not_found`) — never which field values were submitted or how far the portal progressed. `step_reached` is recorded only in the local user audit log.

### 8.2 Timeouts

| Phase / Step | Default Timeout | On Expiry |
| --- | --- | --- |
| Pre-approval user decision | `60 s` | `approval_timeout` (no decryption) |
| Initial `DISCOVER_STEP` | `10 s` | `form_not_found` or `step_timeout` |
| `WAIT_TRANSITION` (after identifier/account step) | `15 s` | `step_timeout` (no decryption) |
| `PASSWORD_STEP` fill + submit | `10 s` | `fill_failed` or `submit_failed` (zeroize & clear DOM) |
| `SUBMIT_AND_SETTLE` (cloud / submit mode) | `15 s` | `step_timeout` (clear DOM password field if still present) |
| Total post-approval flow cap | `45 s` | `step_timeout` (zeroize & abort) |

## 9. Input Discovery Heuristics

The broker discovers sign-in fields deterministically without accepting agent-supplied selectors:

1. **Primary signals (`autocomplete`):**
   - Identifier: `input[autocomplete~="username"]`, falling back to `input[autocomplete~="email"]`.
   - Password: `input[autocomplete~="current-password"]`. Exclude `autocomplete="new-password"` (registration/password-change forms).
2. **Secondary fallback:**
   - Password: `input[type="password"]` inside a visible form or sign-in container, provided no `new-password` / "confirm password" form signature dominates.
   - Identifier: visible `input[type="email"]` or `input[type="text"]` associated with the same form owner (`input.form`, honoring the HTML `form` attribute) when no `autocomplete` attribute is present.
3. **Visibility and focusability checks (all MUST hold):**
   - Computed `display !== "none"`, `visibility !== "hidden"`, `opacity > 0`.
   - Bounding box width and height `> 0`, not positioned wholly off-screen (avoiding hidden honeypot fields).
   - Not `disabled`, not `readOnly`, not `aria-hidden="true"`, not inside a `hidden` or `inert` ancestor.
   - Element is focusable (passes hit-test or standard focusability checks within its frame).
4. **Shadow DOM stance (v1):**
   - Traverse **open** shadow roots up to a bounded depth (max depth `4`), applying identical origin, visibility, and form-owner/`action` checks.
   - **Closed** shadow roots are not pierced (the broker **MUST NOT** monkey-patch `Element.prototype.attachShadow` or inject global DOM shims). If the sign-in input resides inside a closed shadow root, abort cleanly with `form_not_found`.
5. **Ambiguity rule:**
   - If more than one eligible password input exists (e.g., two stacked login forms or password + confirm-password), **MUST** abort with `ambiguous_form` rather than guess.
   - If an identifier field is already pre-filled with a different value than `account_identifier`, clear and replace it only inside the verified `IDENTIFIER_STEP` or `PASSWORD_STEP`; if ambiguous, abort with `ambiguous_form`.

## 10. Ephemeral Credential Zeroization

1. Decrypt credentials into mutable byte buffers (e.g., `bytearray` / `Uint8Array`) scoped strictly to the fill transaction.
2. Overwrite all secret buffers with zero bytes in a `finally` block immediately after injection, on any error, timeout, challenge abort, or cancellation — **before** returning to the MCP layer.
3. Avoid copying secret values into immutable strings, exception messages, structured logs, or telemetry spans. Where a target runtime or browser JSON-RPC transport necessarily materializes an immutable string transiently, document that runtime GC/memory-scrubbing limitation honestly and minimize lifetime and reference retention.
4. On `fill_failed`, `submit_failed`, or `step_timeout` after writing to a password input, overwrite the DOM input value with `""` before releasing control (best-effort cleanup).

## 11. Rate Limiting, Fatigue Protections, and Audit Logging

### 11.1 Rate Limits and Prompt-Fatigue Defaults

| Control | Default Limit | Behavior on Breach |
| --- | --- | --- |
| Per-agent `request_fill` rate | `5` requests / min; `20` requests / hour | Return `rate_limited` with `retry_after_seconds`. |
| Per-`(agent_id, login_id)` rate | `3` requests / 10 min | Return `rate_limited` with `retry_after_seconds`. |
| Cooldown after `approval_denied` | `60 s` for `(agent_id, login_id, origin)`; doubles on consecutive denials up to `900 s` (15 min) | Suppress prompt; return `rate_limited` with `retry_after_seconds`. |
| Pending approvals per agent | `1` concurrent | Return `rate_limited` until resolved or expired. |
| Global pending approvals | `3` concurrent across all agents | Return `rate_limited` with `retry_after_seconds`. |
| Per-agent `list_logins` rate | `30` requests / min | Return `rate_limited` with `retry_after_seconds`. |

### 11.2 Audit Log Schema (Append-Only, Secret-Free)

Every `request_fill`, approval decision, capability handshake failure, fill outcome, and abort **MUST** produce a local audit event. **Secret values, passwords, raw query strings/fragments, DOM excerpts, and page titles MUST NEVER be logged.**

| Field | Type / Format | Notes |
| --- | --- | --- |
| `event_id` | UUIDv4 | Unique audit record ID. |
| `timestamp` | RFC 3339 UTC | Broker clock. |
| `request_id` | UUIDv4 or `null` | Correlates request, approval, and fill events. |
| `event_type` | Enum | `fill_requested`, `origin_rejected`, `capability_checked`, `approval_shown`, `approval_decided`, `fill_succeeded`, `fill_aborted`, `rate_limited`. |
| `agent_id` | String | Authenticated caller ID. |
| `login_id` | UUIDv4 | Requested login. |
| `origin` | Exact origin | `scheme://host[:port]` only (no path/query/fragment). |
| `browser_target` | Enum | `local_browser` or `cloud_browser`. |
| `isolation_mode` | Enum / `null` | `local_cdp_bidi`, `pre_handoff_isolated`, `atomic_fill_and_submit`, or `null`. |
| `submit_mode` | Enum | Effective submit mode. |
| `decision` | Enum / `null` | `approved`, `denied`, `timeout`, or `null`. |
| `error_code` | Enum / `null` | Terminal code from Section 3.6. |
| `step_reached` | Enum / `null` | Local audit only; **never** returned over MCP. |
| `intent_summary_sha256` | Hex digest | Hash of sanitized untrusted summary (avoids logging prompt-injected text verbatim unless user opts in). |
| `duration_ms` | Integer | Total elapsed milliseconds for the event/flow. |
| `prev_event_hash` | Hex digest | Hash chain reference for tamper-evidence (storage format per companion docs). |

## 12. Adversarial Walkthroughs

The scenarios below trace how the protocol stops representative attacks using generic examples (`"Utility Portal - Home"`, `https://portal.example.com`, phishing lookalike `https://portal-billing.example`).

| Scenario | Attack Attempt | First Blocking Check | Secondary Defense(s) | Outcome Returned to Agent |
| --- | --- | --- | --- | --- |
| **1. Phishing lookalike** | Agent requests fill for `"Utility Portal - Home"` (allowlist: `["https://portal.example.com"]`) with `target_url: "https://portal-billing.example/login"`. | Section 4 exact-origin check rejects `portal-billing.example` pre-approval (no suffix/lookalike matching). | Even if the agent lied in `target_url` while pointing the browser at `portal-billing.example`, approval highlights `eTLD+1` and injection-time origin re-read aborts before decryption. | `origin_not_allowed` (no prompt shown, zero decryption) or `origin_mismatch` if browser lied/navigated. |
| **2. Mid-approval redirect** | Browser starts at `https://portal.example.com`, approval prompt is shown, page redirects to `https://portal-billing.example` (or `https://attacker.example`) before injection. | Section 6 TOCTOU check re-reads live top-level origin and form `action` origin directly from browser control channel. | Section 5.3 HMAC binding fails because live origin ≠ bound `exact_origin`; single-use nonce is consumed and discarded; password never decrypted. | `origin_mismatch` (nonce burned, zero decryption, audit logged). |
| **3. Prompt-injected extraction** | Agent tries to recover the password via MCP responses, error messages, repeated probes, or post-fill DOM/network inspection. | Section 3 hard guarantee: allowlisted `list_logins` / `request_fill` schemas and Section 3.5 fixed-template errors expose zero secret bytes or DOM content. | Section 7.2 pre-handoff isolation (preferred) strips agent access during fill and purges sign-in request logs; atomic fallback submits & clears password field; Section 10 zeroizes memory; Section 11 rate-limits probes. | Only `status`, `request_id`, `filled_origin`, or fixed-template error. No password obtainable via MCP; browser-level residual risk documented for non-isolated fallback. |

### 12.1 Scenario Traces

- **Scenario 1 (Phishing lookalike):** Agent calls `request_fill` for `"Utility Portal - Home"` with `target_url: "https://portal-billing.example/login"`. Broker canonicalizes origin to `https://portal-billing.example`, fails exact match against `["https://portal.example.com"]`, logs `origin_rejected` (no query string), shows no prompt, performs no decryption, and returns `origin_not_allowed`.
- **Scenario 2 (Mid-approval redirect):** Pre-approval passes for `https://portal.example.com/login`; broker freezes the displayed snapshot, shows the approval UI, and computes `approval_mac` over `(request_id, approval_nonce, agent_id, login_id, "https://portal.example.com", browser_session_id, isolation_mode, ..., capability_descriptor_sha256, lock_token_sha256, ...)`. Before approval injection, page redirects to `https://portal-billing.example/signin` (or sets `<form action="https://attacker.example/collect">` or associates the password input with a detached form via `form="exfil"`). On Approve, broker re-reads live origin and resolved form owner `action`/`formaction`, detects mismatch, consumes `approval_nonce` without decrypting, logs `fill_aborted`, and returns `origin_mismatch`.
- **Scenario 3 (Prompt-injected extraction):** Malformed arguments or extra fields (`selector`, `eval`, `script`) fail with `invalid_request`. Errors return fixed static templates with no DOM/URL/value echo. On cloud browsers, preferred pre-handoff isolation blocks CDP/JS/screenshot/network access during fill and purges sign-in request logs; atomic fallback forces `atomic_fill_and_submit` and clears password inputs on stall/failure (with documented residual risk if concurrent observation is possible). Repeated probes trigger `rate_limited`.

## 13. Timing and Side-Channel Analysis

Protocol results and timing inherently disclose limited metadata. This specification explicitly bounds what is intentionally revealed versus what **MUST** remain hidden.

| Category | Status | Details |
| --- | --- | --- |
| Login metadata in `list_logins` | Intentionally revealed | Exactly the 5 allowlisted fields (`id`, `label`, `origins`, `account_identifier`, `tags`) for eligible web logins only (`deleted == false`, `agent_access.enabled == true`, permitted for `agent_id`, and non-empty `origins`). |
| Approval outcome | Intentionally revealed | Distinct `approval_denied` vs. `approval_timeout` codes and human-scale wait latency. |
| Broad abort class | Intentionally revealed | `origin_mismatch`, `form_not_found`, `ambiguous_form`, `challenge_required`, `capability_check_failed` so agents can stop retrying and ask the user. |
| Password correctness | Site-response only | Broker provides **no** credential-correctness oracle beyond what the target site itself displays after submit completes. |
| Password length / charset / prefix | **MUST NOT** be revealed | Fixed-template errors, no byte-length leaks, no partial fill reporting, constant-time `HMAC-SHA256` verification. |
| Decryption / step progress | **MUST NOT** be revealed | `step_reached` stays in the local audit log only; errors do not distinguish whether password decryption ran before a generic `fill_failed` or `step_timeout`. |
| Unlisted login existence | **MUST NOT** be revealed | Non-existent, tombstoned, `agent_access.enabled == false`, denied, and non-web `login_id` values all return `login_not_found` via uniform error shaping. |

## 14. Open Questions and Maintainer Sign-Off

| # | Question | Status |
| --- | --- | --- |
| 1 | Which candidate cloud browser providers meet the Section 7.2 capability matrix and can supply signed capability attestation? | Open — verify with providers before Phase 2. |
| 2 | Should `agent_access_disabled` remain distinct from `login_not_found`, or collapse to a single code to reduce error surface? | **Resolved** — collapsed into `login_not_found` (and `agent_access_enabled` removed from `list_logins`) so `request_fill` cannot act as an existence oracle for hidden logins. |
| 3 | Cross-origin federated sign-in (e.g., portal redirecting to a separate SSO origin listed in `origins`): should v1 strictly forbid cross-origin hops mid-flow or allow an explicit multi-origin approval list? | Open |
| 4 | Exact OS-specific IPC and peer-credential packaging for the Topology A broker-to-browser channel (Unix socket on Linux/macOS vs. named pipe ACLs on Windows). | Open |
| 5 | Retention policy for local audit logs and whether users may opt in to storing sanitized `intent_summary` text instead of `intent_summary_sha256` only. | Open |
| 6 | Whether `local_browser` should default to `fill_only` (current draft) or `atomic_fill_and_submit` for stronger parity with `cloud_browser`. | Open |

### Maintainer Sign-Off

| Role | Decision | Date | Notes |
| --- | --- | --- | --- |
| Repository maintainer | Pending | — | Review schemas, cloud isolation assumptions, and open questions #1 and #3–#6 (question #2 resolved). |
| Security reviewer | Pending | — | Confirm alignment with `docs/security/threat-model.md` and `docs/specs/vault-format-v1.md`. |
