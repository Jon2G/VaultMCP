# VaultMCP Encrypted Vault Format Specification (v1)

| Field | Value |
| --- | --- |
| Document ID | `docs/specs/vault-format-v1.md` |
| Format tag | `vault.vmcp/1` (`format_version = 1`, `schema_version = 1`) |
| Status | Draft specification (Phase 1 — pending maintainer sign-off and Phase 2 benchmarks) |
| Tracking | VaultMCP Issue #3 (parent: #1) |
| Primary artifact | Single encrypted file `vault.vmcp` in Google Drive `appDataFolder` |

## 1. Scope and Conventions

This document defines the normative on-disk binary envelope, cryptographic key derivation and authenticated encryption construction, plaintext vault schema, metadata-only agent projection contract, versioning rules, and concurrent-edit/rollback handling for VaultMCP v1.

### 1.1 Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in RFC 2119.

### 1.2 Byte Order and Data Representation

- **Multi-byte integers**: **Unsigned little-endian (LE)** is fixed for every multi-byte integer field across this specification (`u16`, `u32`, `u64`). No field uses big-endian integer encoding.
- **Raw byte sequences**: Fixed identifiers (`magic`), UUID raw bytes (`vault_id`, RFC 9562 canonical byte order 0..15), cryptographic digests (`parent_hash`), CSPRNG inputs (`kdf_salt`, `aead_nonce`), `ciphertext`, and `auth_tag` are opaque byte arrays emitted verbatim without integer endianness swapping.
- **Notation**: Byte ranges `[start..end)` are 0-indexed, inclusive of `start` and exclusive of `end`. `||` denotes exact byte concatenation with no delimiters or padding.

### 1.3 Non-Goals (Out of Scope for v1)

- Multi-file sharded vaults or per-item encrypted Drive objects (v1 uses a single `vault.vmcp` file).
- Cryptographic primitives other than Argon2id, XChaCha20-Poly1305, and SHA-256 (for `parent_hash` and envelope digests).
- TOTP seeds, passkey/WebAuthn private keys, or binary file attachments.
- Account or master-password recovery mechanisms (zero-knowledge design; lost master password means permanent loss of vault access).

---

## 2. Binary Envelope Format (`vault.vmcp`)

### 2.1 Storage Container

The vault is stored as a single binary file named `vault.vmcp` inside the user's Google Drive `appDataFolder`. Conflict copies created during divergence handling MUST use the same binary envelope format under the naming convention specified in Section 9.5.

### 2.2 High-Level Structure

```text
+------------------------------------------------------------------------------+
| Fixed Envelope Header / AEAD AAD                       [0..136)   136 bytes  |
|   magic (8) | format_version (2) | flags (2) | vault_id (16)                 |
|   revision (8) | parent_hash (32)                                            |
|   KDF block (32): alg_id (1) | ver (1) | rsv (2) | m (4) | t (4) | p (4)     |
|                   salt (16)                                                  |
|   AEAD block (28): alg_id (1) | rsv (3) | nonce (24)                         |
|   ciphertext_len (8)                                                         |
+------------------------------------------------------------------------------+
| ciphertext                                    [136..136+L)          L bytes  |
+------------------------------------------------------------------------------+
| Poly1305 auth_tag                             [136+L..152+L)       16 bytes  |
+------------------------------------------------------------------------------+
Total file length = 152 + L bytes
```

### 2.3 Byte-Level Layout Table

All header fields are fixed-size and unconditionally present. There are no optional header fields in v1.

| Offset | Length | Field | Type | Normative Value / Constraint | In AAD |
| ---: | ---: | --- | --- | --- | :---: |
| `0` | `8` | `magic` | `[u8; 8]` | Fixed ASCII `"VMCPVLT\0"` (`56 4D 43 50 56 4C 54 00`). | Yes |
| `8` | `2` | `format_version` | `u16` LE | `1` (`01 00`). Semantic format tag: `vault.vmcp/1`. | Yes |
| `10` | `2` | `flags` | `u16` LE | Reserved bitfield; `MUST` be `0x0000` in v1. | Yes |
| `12` | `16` | `vault_id` | `[u8; 16]` | RFC 9562 UUIDv4 raw bytes identifying the vault. | Yes |
| `28` | `8` | `revision` | `u64` LE | Monotonic counter starting at `1`; MUST satisfy `1 <= revision <= 2^53 - 1`. | Yes |
| `36` | `32` | `parent_hash` | `[u8; 32]` | SHA-256 of the complete previous serialized `vault.vmcp` bytes. All `0x00` for `revision == 1`; MUST be non-zero for `revision > 1`. | Yes |
| `68` | `1` | `kdf_alg_id` | `u8` | `0x01` = Argon2id (RFC 9106). | Yes |
| `69` | `1` | `kdf_version` | `u8` | `0x13` = Argon2 version 19 (`0x13`). | Yes |
| `70` | `2` | `kdf_reserved` | `u16` LE | Reserved; `MUST` be `0x0000` in v1. | Yes |
| `72` | `4` | `kdf_m_cost` | `u32` LE | Argon2id memory cost in KiB (see Section 3.1). | Yes |
| `76` | `4` | `kdf_t_cost` | `u32` LE | Argon2id iteration count / time cost (see Section 3.1). | Yes |
| `80` | `4` | `kdf_p_cost` | `u32` LE | Argon2id degree of parallelism / lanes (see Section 3.1). | Yes |
| `84` | `16` | `kdf_salt` | `[u8; 16]` | 128-bit CSPRNG salt. | Yes |
| `100` | `1` | `aead_alg_id` | `u8` | `0x01` = XChaCha20-Poly1305. | Yes |
| `101` | `3` | `aead_reserved` | `[u8; 3]` | Reserved; `MUST` be `00 00 00` in v1. | Yes |
| `104` | `24` | `aead_nonce` | `[u8; 24]` | 192-bit CSPRNG nonce, fresh on every encryption. | Yes |
| `128` | `8` | `ciphertext_len` | `u64` LE | Byte length `L` of `ciphertext` (excluding the 16-byte `auth_tag`). | Yes |
| `136` | `L` | `ciphertext` | `[u8; L]` | XChaCha20-Poly1305 encrypted plaintext bytes. | No (encrypted) |
| `136+L` | `16` | `auth_tag` | `[u8; 16]` | Poly1305 authentication tag over `AAD` and `ciphertext`. | No (tag) |

The KDF header block spans `[68..100)` (`32` bytes). The AEAD header block spans `[100..128)` (`28` bytes). The complete fixed header spans `[0..136)` (`136` bytes).

### 2.4 Exact AEAD Additional Authenticated Data (AAD) Construction

Every header byte affecting parsing, versioning, key derivation, encryption algorithm selection, payload length, vault identity, or rollback resistance MUST be authenticated. In v1, the AAD is unconditionally the entire 136-byte serialized header:

```text
AAD = envelope[0..136]
    = magic || format_version || flags || vault_id || revision || parent_hash
      || kdf_alg_id || kdf_version || kdf_reserved
      || kdf_m_cost || kdf_t_cost || kdf_p_cost || kdf_salt
      || aead_alg_id || aead_reserved || aead_nonce || ciphertext_len
```

- `len(AAD)` is always exactly `136` bytes.
- No optional fields, dynamic tags, or extra length prefixes exist in `AAD`.
- Readers MUST pass the exact bytes received from storage (`envelope[0..136]`) into the AEAD verification call; they MUST NOT reconstruct or re-serialize header fields before computing verification.

### 2.5 Parse and Structural Validation Rules

Before invoking Argon2id, readers MUST enforce all checks below and fail closed on any violation:

1. **Minimum length**: File length MUST be at least `152` bytes (`136`-byte header + `0`-byte minimum ciphertext + `16`-byte tag). For a valid non-empty JSON vault, `ciphertext_len` MUST be at least `2` bytes (`"{}"`).
2. **Magic**: `envelope[0..8]` MUST equal `56 4D 43 50 56 4C 54 00`.
3. **Version and flags**: `format_version` MUST equal `1`; `flags` MUST equal `0x0000`.
4. **Algorithm identifiers and reserved bytes**: `kdf_alg_id == 0x01`, `kdf_version == 0x13`, `kdf_reserved == 0x0000`, `aead_alg_id == 0x01`, `aead_reserved == 00 00 00`.
5. **KDF parameter bounds**: `kdf_m_cost`, `kdf_t_cost`, and `kdf_p_cost` MUST lie within the enforced floor and ceiling in Section 3.1, MUST satisfy RFC 9106 structural validity (`kdf_m_cost >= 8 * kdf_p_cost`), and MUST satisfy the combined DoS work-factor cap `kdf_m_cost * kdf_t_cost <= 1_048_576` (KiB-passes, computed with overflow-safe `u64` arithmetic before invoking Argon2id).
6. **Exact file length**: `file_length` MUST equal `136 + ciphertext_len + 16`. Both truncated files and files with trailing garbage bytes MUST be rejected. (Check `ciphertext_len` overflow safely using checked arithmetic before adding.)
7. **Revision and `parent_hash` consistency**:
   - `revision` MUST be in `[1, 2^53 - 1]` (ensures exact integer representation in JSON / IEEE-754 runtimes).
   - If `revision == 1`, `parent_hash` MUST be 32 zero bytes (`0x00 * 32`).
   - If `revision > 1`, `parent_hash` MUST NOT be 32 zero bytes.
8. **UUIDv4 syntax**: `vault_id` MUST have RFC 9562 version bits `0100` (byte `6` high nibble `0x4`) and variant bits `10` (byte `8` high two bits `0b10`).
9. **Watermark check**: When a local watermark exists for `vault_id`, compare `revision` and `SHA-256(envelope)` against local state (Section 9.2) before alerting or accepting state.

---

## 3. Key Derivation Function (Argon2id)

VaultMCP v1 derives the 32-byte symmetric encryption key exclusively with Argon2id (RFC 9106, version `0x13`).

### 3.1 Parameter Policy (Proposed Defaults, Floor, and Ceiling)

Parameter defaults below are **proposed defaults pending Phase 2 cross-browser and mobile WASM benchmarking**. No benchmark numbers are assumed in this specification.

| Parameter | Field | Proposed Default | Minimum Floor (reject below) | Sanity Ceiling (reject above) | Unit / Meaning |
| --- | --- | ---: | ---: | ---: | --- |
| Memory cost | `kdf_m_cost` | `65536` (64 MiB) | `19456` (19 MiB) | `262144` (256 MiB) | KiB (`m` in RFC 9106) |
| Time cost | `kdf_t_cost` | `3` | `2` | `16` | Iterations (`t` in RFC 9106) |
| Parallelism | `kdf_p_cost` | `1` | `1` | `8` | Lanes (`p` in RFC 9106) |
| Salt length | `kdf_salt` | `16` | `16` (fixed) | `16` (fixed) | Bytes |
| Output length | — | `32` | `32` (fixed) | `32` (fixed) | Bytes (256-bit key) |

Additional parameter rules:

- RFC 9106 requires `kdf_m_cost >= 8 * kdf_p_cost`. Readers MUST reject headers violating this condition.
- **Combined DoS work-factor ceiling**: In addition to the independent per-parameter ceilings above, readers MUST enforce `kdf_m_cost * kdf_t_cost <= 1_048_576` (KiB-passes, computed with overflow-safe `u64` arithmetic) at parse time **before** invoking Argon2id (pending Phase 2 benchmark confirmation):
  - Proposed default `65536 * 3 = 196_608` -> accepted.
  - `262144 * 4 = 1_048_576` (256 MiB × 4 passes) -> accepted (at ceiling).
  - `65536 * 16 = 1_048_576` (64 MiB × 16 passes) -> accepted (at ceiling).
  - `262144 * 16 = 4_194_304` (256 MiB × 16 passes) -> **rejected** (exceeds ceiling; blocks ~21× default work before AEAD verification).
- **No silent downgrade**: Clients MUST reject any vault whose header parameters fall below the minimum floor, exceed any per-parameter ceiling, or exceed the combined work-factor ceiling (DoS guard). Clients MUST NOT silently clamp, reduce, or substitute weaker parameters, and MUST NOT fall back to legacy KDFs (e.g., PBKDF2 or scrypt).
- A client encountering parameters above the sanity ceiling SHOULD present an explicit error indicating that the file exceeds supported resource limits and MAY be corrupted or maliciously crafted.

### 3.2 Rationale Against WASM 32-Bit and Mobile Browser Constraints

- **WASM 32-bit memory ceiling**: WebAssembly `memory32` has a theoretical 4 GiB address space, but mobile browser tabs (especially iOS Safari and memory-constrained Android WebViews) frequently terminate renderer processes when sustained heap + WASM linear memory allocations spike into the 256–512 MiB range alongside JS runtime overhead.
- **Why 64 MiB proposed default**: `m_cost = 65536` KiB (64 MiB) with `t_cost = 3`, `p_cost = 1` sits comfortably above the OWASP minimum baseline (`19 MiB, t=2, p=1`) while staying well below mobile OOM danger zones. It leaves headroom to raise `t_cost` or `m_cost` in a future parameter upgrade without changing the v1 envelope format.
- **Why `p_cost = 1` by default**: Multi-threaded Argon2id in browsers requires `SharedArrayBuffer` and strict COOP/COEP HTTP headers, which complicate embedded/PWA/MCP deployment and increase peak memory churn across workers. Single-lane `p_cost = 1` yields deterministic single-threaded execution everywhere.
- **Why a 256 MiB ceiling and combined cap**: Without upper bounds, an attacker who swaps `vault.vmcp` with a malicious header advertising `m_cost = 4000000` (4 GiB) or `t_cost = 10000` could crash or freeze the client during unlock (denial-of-service). Even within independent ceilings, `m_cost = 262144, t_cost = 16` would force ~21× the proposed default work before AEAD verification, so the joint `kdf_m_cost * kdf_t_cost <= 1_048_576` cap bounds combined CPU-memory cost.
- **Target unlock latency (qualitative)**: Phase 2 benchmarks should tune defaults so unlock stays responsive on mid-range mobile devices while remaining meaningfully expensive for offline GPU/ASIC brute-force attacks (qualitative target: roughly 0.25–1.5 s on desktop/mobile; exact figures to be measured in Phase 2).

### 3.3 Exact Key Derivation Procedure

1. **Master password normalization**: Encode the master password string using Unicode Normalization Form C (NFC) before UTF-8 encoding (`password_bytes = UTF8(NFC(password))`). Do NOT trim leading or trailing whitespace.
   - *Note*: NFC ensures identical byte sequences across platforms (e.g., macOS NFD vs. Linux/Windows NFC for accented characters).
2. **Domain-separation input**: Use the fixed 20-byte ASCII string as RFC 9106 `associated_data` (`X`). This is the **single normative v1 KDF construction** (no alternative wrapper such as HKDF is permitted in v1; switching constructions requires a `format_version` bump). Phase 2 implementation requirement: the selected Rust/WASM Argon2id crate MUST expose RFC 9106 `associated_data` support directly (not a runtime fallback).
   ```text
   kdf_ad = ASCII("vaultmcp.vmcp.v1.kdf")
          = 76 61 75 6C 74 6D 63 70 2E 76 6D 63 70 2E 76 31 2E 6B 64 66   (20 bytes)
   ```
3. **Secret input**: Empty (`0` bytes) in v1 (no external pepper).
4. **Argon2id invocation**:
   ```text
   key = Argon2id(
       version         = 0x13,
       password        = password_bytes,
       salt            = kdf_salt,          // 16 bytes from header [84..100)
       secret          = "",                // 0 bytes
       associated_data = kdf_ad,            // 20 bytes
       m_cost          = kdf_m_cost,        // KiB from header [72..76)
       t_cost          = kdf_t_cost,        // iterations from header [76..80)
       p_cost          = kdf_p_cost,        // lanes from header [80..84)
       output_len      = 32                 // 256-bit AEAD key
   )
   ```

### 3.4 Salt Freshness and Memory Zeroization

- **Salt freshness**: `kdf_salt` MUST be generated from a platform CSPRNG (`crypto.getRandomValues` in browsers/WASM hosts, OS CSPRNG in native brokers) when creating a vault and MUST be freshly regenerated on every re-encryption, master-password change, or Argon2id parameter upgrade. Implementations MUST check for CSPRNG errors (failing closed and aborting sealing on error) and MUST assert that a newly generated `kdf_salt` is not all-zero bytes before sealing. This is a generation-time guard against broken or stubbed RNGs and does not reject valid read-time test vectors.
- **Session saves**: While a vault remains unlocked in memory, routine item saves MAY reuse the session's derived `key` and `kdf_salt` to avoid forcing master-password re-entry on every edit, **provided** every single encryption generates a fresh 24-byte `aead_nonce` (Section 4.2). Implementations MAY optionally re-derive with a fresh salt on every save.
- **Zeroization expectations**:
  - Implementations MUST explicitly overwrite mutable buffers holding `password_bytes`, `key`, Argon2id working memory, and decrypted plaintext JSON bytes with zeros on vault lock, idle timeout, failed unlock, error exit, and session teardown.
  - Where WASM is used, password bytes, key material, and plaintext parsing SHOULD stay inside WASM linear memory so buffers can be explicitly wiped before freeing.
  - Implementers should note that garbage-collected runtimes (e.g., immutable JavaScript strings) do not guarantee deterministic wiping; minimize the lifetime of secrets outside zeroizable byte arrays.

---

## 4. Authenticated Encryption (XChaCha20-Poly1305)

### 4.1 Construction

VaultMCP v1 uses **XChaCha20-Poly1305** (`draft-irtf-cfrg-xchacha`, combining HChaCha20 subkey derivation with RFC 8439 ChaCha20-Poly1305):

| Parameter | Size | Source |
| --- | ---: | --- |
| Symmetric key (`key`) | `32` bytes (256 bits) | Argon2id output (Section 3.3) |
| Nonce (`aead_nonce`) | `24` bytes (192 bits) | Fresh CSPRNG bytes on every encryption |
| AAD (`AAD`) | `136` bytes | `envelope[0..136]` (Section 2.4) |
| Auth tag (`auth_tag`) | `16` bytes (128 bits) | Poly1305 MAC appended after ciphertext |

```text
(ciphertext, auth_tag) = XChaCha20-Poly1305.Seal(key, aead_nonce, plaintext_utf8_bytes, aad=envelope[0..136])
plaintext_utf8_bytes   = XChaCha20-Poly1305.Open(key, aead_nonce, envelope[136..136+L], envelope[136+L..152+L], aad=envelope[0..136])
```

### 4.2 Nonce Uniqueness and Nonce-Reuse Consequences

- Every encryption operation — including routine edits, conflict copies, re-encryptions, and password changes — MUST generate a brand-new 24-byte `aead_nonce` from a CSPRNG. Implementations MUST check for CSPRNG errors (failing closed and aborting sealing on error) and MUST assert that a newly generated `aead_nonce` is not all-zero bytes before sealing. This is a generation-time guard against broken or stubbed RNGs and does not reject valid read-time test vectors.
- **Consequences of nonce reuse**: Reusing a `(key, aead_nonce)` pair with two different plaintexts under XChaCha20-Poly1305 is catastrophic:
  1. **Confidentiality loss**: Both messages are XORed with the identical ChaCha20 keystream; `C1 XOR C2 = P1 XOR P2`, enabling plaintext recovery.
  2. **Integrity loss**: Reusing a Poly1305 one-time key `r` allows an attacker to solve for `r` algebraically from two tags and forge arbitrary valid ciphertexts and headers under that key.
- **Why random 192-bit nonces are acceptable**: Standard 96-bit random nonces (ChaCha20-Poly1305 / AES-GCM) reach a `2^-32` collision probability around `2^32` messages, making stateless multi-device encryption risky. With a 192-bit XChaCha20 nonce, the birthday bound reaches `2^-32` collision probability only at approximately `2^80` encryptions — astronomically beyond the lifetime of any vault even across billions of edits and offline clients. Stateless CSPRNG nonce generation therefore avoids cross-device nonce-counter synchronization hazards.
- **VM-snapshot caveat**: Random 192-bit nonces preserve uniqueness across offline devices and backup restores only when the host CSPRNG provides fresh entropy. Running a broker from cloned VM snapshots that resume with identical RNG state can cause nonce reuse and is an operational deployment risk outside the cryptographic envelope's control.

### 4.3 Fail-Closed Decryption

- `Open` MUST verify `auth_tag` in constant time.
- On verification failure (wrong password, modified header/AAD, modified ciphertext, or modified tag), `Open` MUST return a generic authentication error and MUST NOT release, parse, or log any partial decrypted bytes.
- Readers SHOULD avoid distinguishing "wrong password" from "tampered envelope" in error paths presented to untrusted callers (both produce AEAD verification failure).

---

## 5. Plaintext Vault Schema (Schema v1)

### 5.1 Serialization Format

Plaintext is encoded as **compact UTF-8 JSON** (RFC 8259):

- No insignificant whitespace, no trailing newline, no comments, no duplicate object keys (readers MUST reject duplicate keys).
- UTF-8 encoded without a Byte Order Mark (BOM).
- **Compression disabled**: Plaintext MUST NOT be compressed before encryption in v1. This avoids compression-ratio length side-channels (CRIME/BREACH-class leakage) and removes decompressor attack surface (zip bombs / parser bugs).
- **Justification over CBOR**: Every target runtime (browsers, WASM hosts, Node/MCP brokers) ships native, battle-tested JSON codecs, reducing dependency and parser surface area. JSON simplifies inspection during Phase 2 debugging and security review. For typical personal/team vaults (tens to hundreds of logins), compact JSON overhead relative to CBOR is negligible compared to network/API framing.

### 5.2 Top-Level Vault Object

| Field | Type | Required | Constraints |
| --- | --- | :---: | --- |
| `schema_version` | integer | Yes | MUST equal `1` for Schema v1. |
| `vault_id` | string | Yes | Canonical lowercase hyphenated UUIDv4. MUST match envelope header `vault_id` byte-for-byte after parsing. |
| `revision` | integer | Yes | Integer in `[1, 2^53 - 1]`. MUST equal envelope header `revision`. |
| `created_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, millisecond precision). Immutable after creation. |
| `updated_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, millisecond precision). MUST satisfy `updated_at >= created_at`. |
| `last_client_id` | string | Yes | Canonical lowercase UUIDv4 identifying the client instance that produced this revision. |
| `items` | array | Yes | Array of `LoginItem` objects. Every `id` MUST be unique within `items`. No hard cap in the vault format; `list_logins` caps its projection at 500 entries with a `truncated` flag per `docs/specs/protected-delivery-protocol.md`. |
| `agents` | array | Yes | Array of `AgentRecord` objects (Section 7). Every `agent_id` MUST be unique within `agents`. |

**Header-to-plaintext binding invariants**: After AEAD verification and JSON parsing, readers MUST verify:
1. `UUID_bytes(plaintext.vault_id) == header.vault_id`
2. `plaintext.revision == header.revision`

Any mismatch MUST cause the vault to be rejected (prevents splicing a re-wrapped or inconsistent inner payload inside a mismatched header).

### 5.3 Login Item Schema (`items[]`)

The schema uses `account_identifier` as the single canonical key for username, email address, or contract/account number (no alias key `username` is permitted in v1). Multiple accounts sharing the same origin are distinct `LoginItem` objects distinguished by unique `id` and required human-readable `label`.

| Field | Type | Required | Constraints |
| --- | --- | :---: | --- |
| `id` | string | Yes | Canonical lowercase UUIDv4. Immutable after creation. |
| `label` | string | Yes | Non-empty trimmed string, `1..128` Unicode code points. Required disambiguator (e.g., `"Utility Portal - Home"`). |
| `origins` | string[] | Yes | Array of normalized origin strings (Section 5.6); `0..32` unique entries. Empty array allowed for non-web entries (which remain valid vault items but are excluded from `list_logins`; see Section 6.1). |
| `account_identifier` | string | Yes | `0..256` Unicode code points (username, email, or account number). |
| `password` | string | Yes | Secret value. `1..1024` Unicode code points when `deleted == false`; MUST be `""` when `deleted == true` (scrubbed). |
| `notes` | string \| null | Yes | Optional secret note (`0..4096` code points) or `null`. MUST be `null` when `deleted == true` (scrubbed). |
| `tags` | string[] | Yes | `0..16` unique ASCII strings, each `1..32` chars, matching `^[a-z0-9][a-z0-9._-]*$` (shared with `docs/specs/protected-delivery-protocol.md`). |
| `agent_access` | object | Yes | Per-item agent access policy (see Section 5.4). |
| `created_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, ms precision). Immutable after creation. |
| `updated_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, ms precision). MUST satisfy `updated_at >= created_at`. |
| `deleted` | boolean | Yes | `false` for live entries; `true` for tombstones. |
| `deleted_at` | string \| null | Yes | MUST be `null` when `deleted == false`. MUST be a valid RFC 3339 UTC timestamp when `deleted == true`. |

**Tombstones and secret scrubbing**:
- Deleting a login MUST convert it into a tombstone (`deleted = true`, `deleted_at = now`, `updated_at = now`) rather than removing the array element immediately, so offline devices can observe the delete during merge.
- Upon tombstoning, `password` MUST be set to `""`, `notes` MUST be set to `null`, and `agent_access.enabled` MUST be set to `false` so deleted secrets are not copied into future revisions. (Older Drive file revisions, if retained by Drive, still contain prior ciphertext until purged.)
- **Tombstone retention**: Clients SHOULD retain tombstones for at least **90 days** before offering optional compaction/garbage collection (pending maintainer sign-off; see Section 11).

### 5.4 Item `agent_access` Sub-Object

| Field | Type | Required | Constraints |
| --- | --- | :---: | --- |
| `enabled` | boolean | Yes | Master flag enabling/disabling agent fill requests for this login. |
| `allow_agents` | string[] | Yes | Array of lowercase UUIDv4 `agent_id` values. Empty array means "all active registered agents allowed unless denied." |
| `deny_agents` | string[] | Yes | Array of lowercase UUIDv4 `agent_id` values. Takes precedence over `allow_agents`. |

**Deterministic access evaluation order** (evaluated for `list_logins` visibility per Section 6.1 — together with excluding empty `origins` — and before prompting the user for per-use fill approval):
1. If `item.deleted == true` -> **DENY**.
2. If `item.agent_access.enabled == false` -> **DENY**.
3. If the requesting `agent_id` is absent from `agents[]` or has `status == "revoked"` -> **DENY**.
4. If `agent_id` is in `item.agent_access.deny_agents` -> **DENY**.
5. If `item.agent_access.allow_agents` is non-empty and `agent_id` is not in it -> **DENY**.
6. Otherwise -> **ELIGIBLE** (still requires explicit per-use user approval before filling).

### 5.5 UUID and Timestamp Formats

- **UUIDv4**: Generated from 122 CSPRNG bits per RFC 9562 (version nibble `4`, variant bits `10xx`). Serialized in JSON as lowercase hyphenated 36-character strings (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`, where `y` is in `{8,9,a,b}`).
- **Timestamps**: Strict RFC 3339 subset in UTC only with millisecond precision and trailing `Z`: `YYYY-MM-DDTHH:MM:SS.sssZ` (example: `"2026-01-15T14:22:10.450Z"`). Numeric timezone offsets (`+00:00`, `+02:00`), missing fractional seconds, and leap-second strings are invalid in v1.
- **Clock skew caveat**: Client clocks may drift. Timestamps drive tie-breaking only where specified in Section 9.4; security invariants (rollback detection, monotonic revision) never rely on wall-clock timestamps.

### 5.6 Origin Normalization and Matching Rules

Fill authorization is strictly origin-scoped. Every URL or origin added to `origins[]` or supplied in a fill request MUST be normalized as follows before storage or comparison:

1. **Extract origin triple `(scheme, host, port)` only**: Path, query string, and fragment are stripped/ignored for matching and authorization. A credential authorized for `https://portal.example.com` matches `https://portal.example.com/login` and `https://portal.example.com/billing`, never a different origin.
2. **Reject userinfo and wildcards**: Any input containing userinfo (`user:pass@host`) or wildcard characters (`*`) MUST be rejected.
3. **Scheme**: Lowercase ASCII. MUST be `https`. All other schemes (`http`, `file`, `ftp`, `javascript`, `data`, `chrome-extension`, etc.) MUST be rejected unconditionally in v1 (no `http://` loopback exception).
4. **Host**:
   - Convert Unicode internationalized domain names to canonical lowercase ASCII A-label form using **non-transitional** UTS #46 / IDNA2008 (`RFC 5890–5895`) processing prior to storage and matching (matching `docs/specs/protected-delivery-protocol.md`).
   - Reject trailing-dot FQDNs (e.g., `https://example.com.`) unconditionally to prevent ambiguous host comparisons.
   - Format IPv6 literals bracketed and canonically compressed per RFC 5952 (e.g., `[::1]`).
5. **Port**: Omit the default port (`443` for `https`). Retain explicit non-default ports (e.g., `https://portal.example.com:8443`).
6. **Exact match only**: A normalized request origin `R` matches a login item if and only if `R` is byte-for-byte equal to an element of `item.origins`. Subdomain inheritance (`https://sub.example.com` vs. `https://example.com`), suffix matching, and path-prefix matching are forbidden.

### 5.7 Schema v1 JSON Schema Reference (Summary)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "VaultMCP Plaintext Vault v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "vault_id", "revision", "created_at", "updated_at", "last_client_id", "items", "agents"],
  "properties": {
    "schema_version": { "const": 1 },
    "vault_id": { "$ref": "#/$defs/uuidv4" },
    "revision": { "type": "integer", "minimum": 1, "maximum": 9007199254740991 },
    "created_at": { "$ref": "#/$defs/utcTimestamp" },
    "updated_at": { "$ref": "#/$defs/utcTimestamp" },
    "last_client_id": { "$ref": "#/$defs/uuidv4" },
    "items": { "type": "array", "items": { "$ref": "#/$defs/loginItem" } },
    "agents": { "type": "array", "items": { "$ref": "#/$defs/agentRecord" } }
  },
  "$defs": {
    "uuidv4": { "type": "string", "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" },
    "utcTimestamp": { "type": "string", "pattern": "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$" },
    "loginItem": {
      "type": "object", "additionalProperties": false,
      "required": ["id", "label", "origins", "account_identifier", "password", "notes", "tags", "agent_access", "created_at", "updated_at", "deleted", "deleted_at"],
      "properties": {
        "id": { "$ref": "#/$defs/uuidv4" },
        "label": { "type": "string", "minLength": 1, "maxLength": 128 },
        "origins": { "type": "array", "maxItems": 32, "uniqueItems": true, "items": { "type": "string" } },
        "account_identifier": { "type": "string", "maxLength": 256 },
        "password": { "type": "string", "maxLength": 1024 },
        "notes": { "type": ["string", "null"], "maxLength": 4096 },
        "tags": { "type": "array", "maxItems": 16, "uniqueItems": true, "items": { "type": "string", "minLength": 1, "maxLength": 32, "pattern": "^[a-z0-9][a-z0-9._-]*$" } },
        "agent_access": {
          "type": "object", "additionalProperties": false,
          "required": ["enabled", "allow_agents", "deny_agents"],
          "properties": {
            "enabled": { "type": "boolean" },
            "allow_agents": { "type": "array", "uniqueItems": true, "items": { "$ref": "#/$defs/uuidv4" } },
            "deny_agents": { "type": "array", "uniqueItems": true, "items": { "$ref": "#/$defs/uuidv4" } }
          }
        },
        "created_at": { "$ref": "#/$defs/utcTimestamp" },
        "updated_at": { "$ref": "#/$defs/utcTimestamp" },
        "deleted": { "type": "boolean" },
        "deleted_at": { "oneOf": [{ "$ref": "#/$defs/utcTimestamp" }, { "type": "null" }] }
      }
    },
    "agentRecord": {
      "type": "object", "additionalProperties": false,
      "required": ["agent_id", "name", "status", "created_at", "revoked_at", "revocation_reason", "updated_at"],
      "properties": {
        "agent_id": { "$ref": "#/$defs/uuidv4" },
        "name": { "type": "string", "minLength": 1, "maxLength": 64 },
        "status": { "enum": ["active", "revoked"] },
        "created_at": { "$ref": "#/$defs/utcTimestamp" },
        "revoked_at": { "oneOf": [{ "$ref": "#/$defs/utcTimestamp" }, { "type": "null" }] },
        "revocation_reason": { "type": ["string", "null"], "maxLength": 256 },
        "updated_at": { "$ref": "#/$defs/utcTimestamp" }
      }
    }
  }
}
```

*Note*: Cross-field invariants (`deleted == true` implies `password == ""`, `notes == null`, `deleted_at != null`, `agent_access.enabled == false`; `status == "revoked"` implies `revoked_at != null` and is permanently terminal for that `agent_id` in v1; `updated_at >= created_at`; normalized `https` origins; unique `id` / `agent_id`) MUST be enforced by application-level validators in addition to JSON Schema validation.

---

## 6. Metadata-Only Projection Contract (`list_logins`)

The MCP `list_logins` tool exposes strictly non-secret metadata so an AI agent can disambiguate multiple accounts on the same origin without ever receiving secret values.

### 6.1 Exact Allowlist Schema

Each element returned by `list_logins` MUST contain **exactly** these 5 fields (`additionalProperties: false`):

| Output Field | Type | Source in `LoginItem` | Purpose |
| --- | --- | --- | --- |
| `id` | string (UUIDv4) | `item.id` | Stable handle for requesting a fill. |
| `label` | string | `item.label` | Human-readable account disambiguator. |
| `origins` | string[] | `item.origins` (copied array) | Normalized non-empty origins (`1..32` entries; non-web items with empty `origins` are excluded from `list_logins`). |
| `account_identifier` | string | `item.account_identifier` | Username/email/account ID needed to choose among accounts. |
| `tags` | string[] | `item.tags` (copied array) | User-assigned categorization tags (`0..16` entries, `1..32` chars, `^[a-z0-9][a-z0-9._-]*$`). |

**Strict least-privilege visibility filter**: `list_logins` MUST exclude any item for which **any** of the following holds:
1. `item.deleted == true` (tombstoned),
2. `item.agent_access.enabled == false`,
3. the calling `agent_id` is absent from `agents[]` or has `status == "revoked"`,
4. the calling `agent_id` is in `item.agent_access.deny_agents`,
5. `item.agent_access.allow_agents` is non-empty and the calling `agent_id` is not in it, or
6. `item.origins` is empty (non-web entries remain valid vault items with `0..32` origins in `items[]`, but are never projected into `list_logins`, which is why the delivery response schema can require `minItems: 1`).

Vault format v1 imposes no hard cap on `items[]`. Per `docs/specs/protected-delivery-protocol.md`, `list_logins` caps its projected response array at `500` eligible entries and sets a `truncated` boolean flag when more eligible items exist.

### 6.2 Explicitly Forbidden Fields

The following fields MUST NEVER appear in a `list_logins` response, not even as `null`, `""`, or `undefined`-equivalent properties:

- `password`
- `notes`
- `agent_access` (full object, including `allow_agents` and `deny_agents`, to avoid leaking policy topology or other agents' identifiers)
- `created_at`, `updated_at`, `deleted`, `deleted_at`
- Any vault-level or envelope-level metadata (`vault_id`, `revision`, `last_client_id`, `agents`, KDF/AEAD parameters, `kdf_salt`, `aead_nonce`, `parent_hash`, derived keys)
- Any future or unknown fields added to `LoginItem`

### 6.3 Allowlist Construction Rule

> **Normative rule**: Implementations MUST build the `list_logins` projection by allocating a fresh empty object and explicitly copying only the 5 allowlisted fields (`id`, `label`, `origins`, `account_identifier`, `tags`). Implementations MUST NOT clone a full `LoginItem` and delete, strip, or omit secret fields.

Rationale: Allowlist construction fails closed when new secret fields are added in future schema versions; denylist/delete patterns silently leak newly added fields. Outbound MCP responses SHOULD be validated against the strict 5-field projection schema (`additionalProperties: false`) immediately prior to serialization.

---

## 7. Registered-Agent and Revocation Metadata Placement

### 7.1 Architectural Decision

**Decision**: Store authoritative registered-agent records and global revocation state **synced inside the encrypted vault (`agents[]` in Schema v1)**, supplemented strictly by a **non-authoritative local broker store** for device-local secrets, local kill-switch state, and revision/revocation caches.

### 7.2 Trade-Off Comparison

| Criterion | Synced in Vault (`agents[]`) — Chosen | Local Broker Store Only |
| --- | --- | --- |
| Cross-device revocation | Revoking an agent on Device A propagates to Device B on next sync. | Revoking on Device A leaves Device B trusting the agent until manually updated. |
| Privacy (zero-knowledge) | Agent names, count, and revocation history remain encrypted from Google. | Never leaves device, but lacks backup across devices. |
| Tamper / rollback protection | Covered by AEAD, `parent_hash`, and local revision watermark. | Depends entirely on local OS storage integrity. |
| Offline enforcement latency | Eventually consistent; immediate locally via kill-switch cache, remote on next sync. | Immediate locally; no propagation model. |
| Device-local ephemeral secrets | MUST NOT store pairing private keys or session tokens in vault. | Natural home for ephemeral pairing keys, tokens, and watermarks. |

### 7.3 `AgentRecord` Schema (`agents[]`)

| Field | Type | Required | Constraints |
| --- | --- | :---: | --- |
| `agent_id` | string | Yes | Canonical lowercase UUIDv4, immutable after creation. |
| `name` | string | Yes | Trimmed human-readable label, `1..64` Unicode code points. |
| `status` | string | Yes | `"active"` or `"revoked"`. |
| `created_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, ms precision). |
| `revoked_at` | string \| null | Yes | `null` when `"active"`; required RFC 3339 UTC timestamp when `"revoked"`. |
| `revocation_reason` | string \| null | Yes | Optional reason (`0..256` code points) or `null`. |
| `updated_at` | string | Yes | RFC 3339 UTC timestamp (`Z`, ms precision). |

### 7.4 Consistency Guarantees and Limits

- **Guarantee — Terminal monotonic revocation**: Once an `agent_id` is marked `"revoked"`, that state is **permanently terminal** for that `agent_id` in v1; merging two diverged vaults MUST keep `"revoked"` (Section 9.4). Re-enrolling a previously revoked agent MUST generate a fresh UUIDv4 `agent_id`.
- **Guarantee — Immediate local kill-switch**: Revoking an agent on a running broker MUST immediately record the revocation in the local broker store (blocking subsequent requests in-process) and enqueue a vault write to sync the `"revoked"` record to Drive. Authentication and local revocation checks MUST run fail-closed **before** exposing vault-lock status (see `docs/specs/protected-delivery-protocol.md` for bearer-token hashing and evaluation-order requirements).
- **Limit — Eventual consistency across devices**: Revocation propagation across distinct devices is bounded by each broker's sync/poll interval and network connectivity. An offline broker cannot observe a revocation performed on another device until it reconnects and fetches the newer `vault.vmcp`.
- **Limit — Device-local material stays local**: Broker pairing private keys, active session tokens, approval UI state, local `(vault_id, highest_seen_revision)` watermarks, and audit logs MUST remain in the local broker store and MUST NOT be written into `vault.vmcp`.

---

## 8. Versioning and Migration Strategy

### 8.1 Two Independent Version Numbers

| Version Field | Location | Type | Purpose |
| --- | --- | --- | --- |
| `format_version` | Envelope header `[8..10)` | `u16` LE | Binary layout, KDF/AEAD algorithm registry, AAD definition. |
| `schema_version` | Plaintext JSON root | integer | Plaintext structure, field semantics, projection/merge rules. |

Separating the two versions allows adding optional plaintext fields or schema evolutions (`format_version = 1, schema_version = 2`) without altering the binary envelope, and allows adding new crypto algorithms (`format_version = 2`) without redefining login items.

### 8.2 Compatibility Matrix

| Reader Supports | File `format_version` | Inner `schema_version` | Required Reader Behavior |
| --- | --- | --- | --- |
| `fmt=1, sch=1` | `1` | `1` | Normal read and write. |
| `fmt=1, sch=1` | `> 1` | (unknown) | **Fail closed** before KDF/AEAD. Inform user client upgrade is required. MUST NOT overwrite remote file. |
| `fmt=1, sch=1` | `1` | `> 1` | **Fail closed** after AEAD verify. Refuse to mutate or return items. MUST NOT overwrite remote file. |
| `fmt=2, sch=2` | `1` | `1` | Open read-only or offer explicit user-confirmed upgrade to `fmt=2 / sch=2` via Section 8.4. |
| `fmt=2, sch=2` | `2` | `1` | Valid if reader retains v1 schema decoder; offer explicit schema upgrade if desired. |
| Any reader | `0` | Any | **Reject** as invalid/corrupt (version `0` is reserved). |

### 8.3 Unknown-Version Behavior

- A client encountering an unknown `format_version`, unknown nonzero `flags`, unknown `kdf_alg_id` / `kdf_version`, unknown `aead_alg_id`, or unknown `schema_version` MUST **fail closed**.
- The client MUST NOT attempt best-effort parsing, skip unknown fields while writing back, or upload a replacement `vault.vmcp` over the newer-format file on Drive.

### 8.4 Safe Migration and Re-Encryption Path

Re-encryption is required whenever changing the master password, upgrading Argon2id parameters, or migrating `format_version` / `schema_version`. Re-encryption MUST follow this exact sequence:

1. Fetch and verify the current remote `vault.vmcp` against AEAD, structural rules, and the local watermark; record `base_etag` / `headRevisionId` and `prev_hash = SHA-256(prev_envelope_bytes)`.
2. Obtain explicit user confirmation (never silently upgrade format or parameters in the background).
3. Save an encrypted local recovery copy of the previous `vault.vmcp` bytes before modifying anything.
4. Generate a **fresh 16-byte CSPRNG `kdf_salt`** and a **fresh 24-byte CSPRNG `aead_nonce`**.
5. Validate target Argon2id parameters against `[floor, ceiling]` (Section 3.1) and derive the new 32-byte `new_key` using the target master password (NFC-normalized UTF-8) and `kdf_ad`.
6. Update plaintext: set target `schema_version`, set `revision = prev_revision + 1`, update `updated_at` and `last_client_id`.
7. Build the new 136-byte header with `parent_hash = prev_hash`, fresh `kdf_salt`, fresh `aead_nonce`, new KDF params, and exact `ciphertext_len`.
8. Seal plaintext with XChaCha20-Poly1305 using `new_key` and `AAD = new_header[0..136]`.
9. **In-memory round-trip check**: Verify the newly produced envelope bytes pass parse validation, AEAD `Open`, and schema validation using `new_key` before uploading.
10. Upload using the optimistic concurrency check (Section 9.1). If the remote head moved during re-encryption, abort the upload and run divergence handling (Section 9.3) — do NOT overwrite the newer remote revision.
11. Advance the local `(vault_id, highest_seen_revision, highest_seen_envelope_hash)` watermark **only after** confirmed remote commit. Zeroize old key material, new key material (if locking), and plaintext buffers.

---

## 9. Concurrent-Edit Conflict and Rollback Strategy

Google Drive `appDataFolder` provides no automatic CRDT merging. VaultMCP combines transport-level optimistic concurrency with cryptographically authenticated revision chains and local watermarks.

### 9.1 Concurrency Primitives

| Layer | Mechanism | What It Protects Against |
| --- | --- | --- |
| Transport | Drive file `headRevisionId` / `ETag` (conditional write where supported; pre-write check + post-write read-back fallback) | Blindly overwriting a concurrent upload between fetch and write. |
| Envelope (authenticated) | `revision: u64` LE + `parent_hash: SHA-256(prev_envelope_bytes)` inside AAD | Tampered revision counters, spliced histories, silent forks. |
| Local device state | Persistent `(vault_id, highest_seen_revision, highest_seen_envelope_hash, updated_at)` watermark | Malicious server replaying an older valid envelope (`N-1` rollback) or serving a different envelope at revision `N` (equivocation). |

*Note on Drive API conditional writes*: Phase 2 MUST verify exact conditional-write support (`If-Match` / `headRevisionId` preconditions) for Drive v3 `appDataFolder` endpoints. Where atomic conditional updates are unavailable on a given endpoint, clients MUST check `headRevisionId` immediately before upload, perform a read-after-write verification comparing `SHA-256(remote_bytes)` to the uploaded envelope hash, and treat any mismatch as `DIVERGED_EDITS`.

### 9.2 Local Watermark Rules and First-Seen Device Caveat

- Each broker persists `(vault_id, highest_seen_revision, highest_seen_envelope_hash, updated_at)` in local durable storage outside Google Drive.
- On every fetch of `vault.vmcp` (after AEAD verification and header-to-plaintext checks):
  - If `vault.vmcp` is absent from `appDataFolder` (e.g., HTTP 404 / deleted) **and** a local watermark exists for `vault_id` -> **`SUSPECTED_ROLLBACK`** (hard stop; clients MUST NOT treat this as a first-run empty vault, MUST alert the user that the remote vault disappeared despite prior revision `N`, MUST preserve the local encrypted cache and watermark, and MUST require explicit user action to restore from export or intentionally re-initialize).
  - `remote.revision < watermark.highest_seen_revision` -> **`SUSPECTED_ROLLBACK`** (hard stop).
  - `remote.revision == watermark.highest_seen_revision` and `SHA-256(remote) != watermark.highest_seen_envelope_hash` -> **`SUSPECTED_ROLLBACK`** (equivocation / forked replay; hard stop).
  - `remote.revision == watermark.highest_seen_revision` and hash matches -> up to date.
  - `remote.revision > watermark.highest_seen_revision` -> valid forward advance; if `remote.revision == local_prev.revision + 1` and the client caches `local_prev_bytes`, verify `remote.parent_hash == SHA-256(local_prev_bytes)` (a mismatch signals skipped/rewritten history and MUST alert the user).
- The watermark MUST only advance **after** (a) successful AEAD verification and structural validation of a fetched remote vault, or (b) confirmed remote commit of a pushed revision.
- The watermark MUST NOT decrement automatically. Resetting it requires an explicit, heavily warned user recovery command after out-of-band verification of Drive revision history.
- **First-seen device caveat (TOFU)**: A newly initialized device (or a device whose local broker storage was wiped) has no prior watermark. It therefore cannot detect a server rollback performed *before* its first unlock — including an older authentic pre-upgrade envelope carrying weaker (still >= floor) Argon2id parameters (Trust On First Use). Mitigation is limited to out-of-band verification; first-seen unlock UI SHOULD display the envelope's `revision` and Argon2id `(kdf_m_cost, kdf_t_cost, kdf_p_cost)` parameters for optional comparison against another trusted device.

### 9.3 Conflict Resolution State Machine

```mermaid
stateDiagram-v2
    [*] --> FETCH_HEAD
    FETCH_HEAD --> SUSPECTED_ROLLBACK: "rev < watermark OR (rev == watermark AND hash mismatch) OR (missing remote AND watermark exists)"
    FETCH_HEAD --> STALE_REMOTE: "rev > base_rev AND no local edits"
    FETCH_HEAD --> DIVERGED_EDITS: "rev > base_rev AND local edits exist"
    FETCH_HEAD --> CLEAN_PUSH: "rev == base_rev AND headRevisionId matches AND local edits exist"
    FETCH_HEAD --> SYNCED: "rev == base_rev AND no local edits"

    STALE_REMOTE --> SYNCED: "verify AEAD + chain, update local state & watermark"
    CLEAN_PUSH --> SYNCED: "upload rev+1, verify commit, update watermark"
    CLEAN_PUSH --> DIVERGED_EDITS: "remote moved during upload (precondition/verify mismatch)"

    DIVERGED_EDITS --> AUTO_MERGED: "all entry deltas safe (disjoint/identical/non-secret LWW)"
    DIVERGED_EDITS --> TOMBSTONE_VS_EDIT: "same id deleted on one side & edited on other"
    DIVERGED_EDITS --> USER_GUIDED_CONFLICT: "overlapping secret/policy edit or unsafe merge"

    TOMBSTONE_VS_EDIT --> AUTO_MERGED: "deleted_at > edit.updated_at (tombstone wins)"
    TOMBSTONE_VS_EDIT --> USER_GUIDED_CONFLICT: "edit.updated_at >= deleted_at"

    AUTO_MERGED --> CLEAN_PUSH: "stage merged state at remote_rev + 1 (parent_hash = hash(remote))"
    USER_GUIDED_CONFLICT --> CONFLICT_COPY_SAVED: "preserve encrypted conflict copy; never overwrite remote"
    CONFLICT_COPY_SAVED --> [*]
    SUSPECTED_ROLLBACK --> [*]
    SYNCED --> [*]
```

| State | Entry Condition | Required Action | Remote Overwrite? | Watermark Change? |
| --- | --- | --- | --- | --- |
| `SYNCED` | Remote `rev == base_rev`, hashes match, no local edits. | No-op. | No | No |
| `CLEAN_PUSH` | Local edits pending, remote `headRevisionId`/`rev`/`hash` match base. | Write `rev = base_rev + 1` with `parent_hash = SHA-256(base_bytes)` and fresh 24B nonce; verify commit. | Conditional update only | Advance to `rev + 1` after commit |
| `STALE_REMOTE` | No local edits, remote `rev > watermark` (and `> base_rev`). | Fetch, verify AEAD + structural checks + `parent_hash` continuity if prior bytes cached; reload state. | No | Advance to remote `rev` |
| `DIVERGED_EDITS` | Local edits pending AND remote `rev > base_rev` (or upload precondition failed). | Verify remote AEAD + watermark; classify every `id` / `agent_id` delta using Section 9.4. Never blindly overwrite remote. | Never before merge/resolve | Advance to remote `rev` once verified |
| `TOMBSTONE_VS_EDIT` | Same `item.id` has `deleted == true` on one branch and `deleted == false` edits on the other. | Apply Section 9.4 Case D (`deleted_at > edit.updated_at` -> tombstone wins; else `USER_GUIDED_CONFLICT`). | No | No extra change |
| `USER_GUIDED_CONFLICT` | Unsafe merge (differing `password`, `notes`, `agent_access`, `origins`, or `account_identifier`, or `edit.updated_at >= deleted_at`). | Save encrypted conflict copy (Section 9.5), retain remote as current head, present side-by-side diff for explicit user resolution. | **Never** | Keep remote watermark |
| `SUSPECTED_ROLLBACK` | Remote `rev < watermark.rev`, OR `rev == watermark.rev` with different `SHA-256(remote)`, OR remote `vault.vmcp` missing (HTTP 404) while a local watermark exists. | **Hard stop**. Fail closed, alert user with local vs. remote state (revision/hash or disappearance), preserve local encrypted cache/watermark, block push, and (if missing) require explicit user action to restore from export or intentionally re-initialize. | **Never** | **Never decrement** |

### 9.4 Deterministic Entry-Level Merge Rules

When classifying `DIVERGED_EDITS` (local draft `L` vs. verified remote head `R`, with common base `B` if retained in session):

- **Case A — Disjoint `item.id`**: Item added or modified on only one side -> keep the modified/added entry (union by `id`).
- **Case B — Identical entry**: Same `item.id` on both `L` and `R` with all semantic fields identical -> deduplicate into one entry.
- **Case C — Both live, same `item.id`, differing fields**:
  - If `password`, `notes`, `agent_access`, `origins`, or `account_identifier` differ between `L` and `R` -> **`USER_GUIDED_CONFLICT`** (never silently discard a password, note, access restriction, origin removal, or account identifier change).
  - Else (`password`, `notes`, `agent_access`, `origins`, and `account_identifier` are byte-for-byte identical; only display metadata `label` or `tags` differ) -> deterministic Last-Writer-Wins (LWW) using `updated_at`; if `updated_at` is equal, tie-break by lexicographically greater `last_client_id` of the branch that authored the revision (deterministic across all devices).
  - If `L` and `R` both remain live and no common base `B` is available to confirm whether a display-metadata change was intentional, clients MAY still escalate to `USER_GUIDED_CONFLICT` if preferred by policy.
- **Case D — `TOMBSTONE_VS_EDIT` (same `item.id`)**:
  - Both branches tombstoned (`deleted == true` on both): tombstone wins; keep the later `deleted_at` and ensure `password == ""`, `notes == null`, `agent_access.enabled == false`.
  - One tombstoned, one edited live:
    - If `tombstone.deleted_at > edit.updated_at`: delete-after-edit -> **tombstone wins** (item remains deleted and scrubbed).
    - If `edit.updated_at >= tombstone.deleted_at`: **`USER_GUIDED_CONFLICT`** (do not silently drop a newer/concurrent edit, and do not silently resurrect a deleted login without confirmation).
- **Case E — `agents[]` registry (keyed by `agent_id`)**:
  - Disjoint `agent_id`: union.
  - Identical record: deduplicate.
  - **Revocation always wins (terminal)**: if either `L` or `R` has `status == "revoked"`, the merged record MUST remain `"revoked"` permanently for that `agent_id` (Section 7.4), with the earlier `revoked_at` (and non-null `revocation_reason` if either side supplied one).

When all deltas auto-merge cleanly, the merged vault is staged with `revision = R.revision + 1`, `parent_hash = SHA-256(R_envelope_bytes)`, and a fresh 24-byte `aead_nonce`, then pushed via `CLEAN_PUSH`.

### 9.5 Conflict Copy Preservation

Whenever entering `USER_GUIDED_CONFLICT` (or if the user saves a disputed branch during `SUSPECTED_ROLLBACK`):

- Persist the local unsaved branch as a separate encrypted file inside `appDataFolder` using the opaque naming pattern:
  ```text
  vault.conflict-<random_hex>.vmcp
  ```
  where `<random_hex>` is 128 CSPRNG bits encoded as 32 lowercase hexadecimal characters (generated fail-closed with a non-zero assertion). Using an opaque random suffix avoids exposing conflict timestamps, revision numbers, or client ID prefixes in Drive filenames; all conflict metadata remains inside the encrypted envelope.
- Conflict copies MUST use the full `vault.vmcp` v1 binary envelope format with a fresh 24-byte `aead_nonce` and MUST remain encrypted at rest (never written as plaintext).
- Never delete or overwrite the remote `vault.vmcp` while an unresolved conflict copy exists unless the user explicitly commits a resolution referencing `parent_hash = SHA-256(current_remote_bytes)`.

---

## 10. Verification

### 10.1 Paper Dry-Run Encode/Decode Walkthrough

This walkthrough demonstrates a v1 vault (`revision = 4`) containing three generic utility accounts sharing a single origin `https://portal.example.com`. All UUIDs, hashes, salts, nonces, and passwords below are illustrative placeholders (not real credentials, brands, or people).

#### Step 1: Plaintext Object (Compact UTF-8 JSON)

The canonical compact JSON payload (no whitespace/newlines) serializes to **1,837 bytes** (`L = 1837 = 0x072D`):

```json
{
  "schema_version": 1,
  "vault_id": "8f14e45f-ceea-467a-9b3c-1d2e3f4a5b6c",
  "revision": 4,
  "created_at": "2026-01-10T08:00:00.000Z",
  "updated_at": "2026-01-15T14:22:10.450Z",
  "last_client_id": "c4ca4238-a0b9-4382-8dcc-509a6f75849b",
  "items": [
    {
      "id": "11111111-1111-4111-8111-111111111101", "label": "Utility Portal - Home",
      "origins": ["https://portal.example.com"], "account_identifier": "home-acct-001",
      "password": "EXAMPLE-PASSWORD-HOME-NOT-REAL", "notes": "Main residence contract",
      "tags": ["utility", "home"],
      "agent_access": { "enabled": true, "allow_agents": ["a1b2c3d4-0000-4000-8000-000000000001"], "deny_agents": [] },
      "created_at": "2026-01-10T08:05:00.000Z", "updated_at": "2026-01-10T08:05:00.000Z", "deleted": false, "deleted_at": null
    },
    {
      "id": "11111111-1111-4111-8111-111111111102", "label": "Utility Portal - Office",
      "origins": ["https://portal.example.com"], "account_identifier": "office-acct-002",
      "password": "EXAMPLE-PASSWORD-OFFICE-NOT-REAL", "notes": null,
      "tags": ["utility", "work"],
      "agent_access": { "enabled": true, "allow_agents": [], "deny_agents": [] },
      "created_at": "2026-01-11T09:15:00.000Z", "updated_at": "2026-01-12T10:00:00.000Z", "deleted": false, "deleted_at": null
    },
    {
      "id": "11111111-1111-4111-8111-111111111103", "label": "Utility Portal - Parents House",
      "origins": ["https://portal.example.com"], "account_identifier": "parents-acct-003",
      "password": "EXAMPLE-PASSWORD-PARENTS-NOT-REAL", "notes": "Billing contact: secondary phone",
      "tags": ["utility", "family"],
      "agent_access": { "enabled": false, "allow_agents": [], "deny_agents": [] },
      "created_at": "2026-01-14T16:40:00.000Z", "updated_at": "2026-01-15T14:22:10.450Z", "deleted": false, "deleted_at": null
    }
  ],
  "agents": [
    {
      "agent_id": "a1b2c3d4-0000-4000-8000-000000000001", "name": "Example Desktop Agent", "status": "active",
      "created_at": "2026-01-10T08:01:00.000Z", "revoked_at": null, "revocation_reason": null, "updated_at": "2026-01-10T08:01:00.000Z"
    }
  ]
}
```

#### Step 2: Assemble 136-Byte Envelope Header (= Exact AEAD AAD)

| Range | Len | Field | Encoded Hex Bytes (LE where integer) | Meaning |
| --- | ---: | --- | --- | --- |
| `[0..8)` | 8 | `magic` | `56 4d 43 50 56 4c 54 00` | `"VMCPVLT\0"` |
| `[8..10)` | 2 | `format_version` | `01 00` | `1` (`u16` LE) |
| `[10..12)` | 2 | `flags` | `00 00` | `0` (`u16` LE) |
| `[12..28)` | 16 | `vault_id` | `8f 14 e4 5f ce ea 46 7a 9b 3c 1d 2e 3f 4a 5b 6c` | UUIDv4 bytes |
| `[28..36)` | 8 | `revision` | `04 00 00 00 00 00 00 00` | `4` (`u64` LE) |
| `[36..68)` | 32 | `parent_hash` | `9f 86 d0 81 ... b0 f0 0a 08` (32 bytes) | Illustrative `SHA-256(rev 3 bytes)` |
| `[68..69)` | 1 | `kdf_alg_id` | `01` | Argon2id |
| `[69..70)` | 1 | `kdf_version` | `13` | Version 19 |
| `[70..72)` | 2 | `kdf_reserved` | `00 00` | `0` |
| `[72..76)` | 4 | `kdf_m_cost` | `00 00 01 00` | `65536` KiB (64 MiB, `u32` LE) |
| `[76..80)` | 4 | `kdf_t_cost` | `03 00 00 00` | `3` (`u32` LE) |
| `[80..84)` | 4 | `kdf_p_cost` | `01 00 00 00` | `1` (`u32` LE) |
| `[84..100)` | 16 | `kdf_salt` | `a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90` | Placeholder CSPRNG salt |
| `[100..101)` | 1 | `aead_alg_id` | `01` | XChaCha20-Poly1305 |
| `[101..104)` | 3 | `aead_reserved` | `00 00 00` | Zeroed |
| `[104..128)` | 24 | `aead_nonce` | `00 11 22 33 ... 05 06 07 08` (24 bytes) | Placeholder fresh CSPRNG nonce |
| `[128..136)` | 8 | `ciphertext_len` | `2d 07 00 00 00 00 00 00` | `1837` (`u64` LE) |

#### Step 3: Encode

1. Derive `key` (32 bytes) via Argon2id using NFC-normalized password, `kdf_salt`, `kdf_ad = "vaultmcp.vmcp.v1.kdf"`, `m = 65536`, `t = 3`, `p = 1`.
2. Seal the 1,837-byte compact JSON with XChaCha20-Poly1305(`key`, `aead_nonce`, `plaintext`, `AAD = header[0..136]`), yielding `1837`-byte `ciphertext` and `16`-byte `auth_tag`.
3. Output `header[0..136] || ciphertext[0..1837] || auth_tag[0..16]`. Total file size = `136 + 1837 + 16 = 1989` bytes.

#### Step 4: Decode and Verify

1. Confirm `len(file) >= 152`; parse fixed fields in LE order.
2. Verify `magic == "VMCPVLT\0"`, `format_version == 1`, `flags == 0`, `kdf_alg_id == 0x01`, `kdf_version == 0x13`, `kdf_reserved == 0`, `aead_alg_id == 0x01`, `aead_reserved == 00 00 00`.
3. Check `kdf_m_cost = 65536` in `[19456, 262144]`, `kdf_t_cost = 3` in `[2, 16]`, `kdf_p_cost = 1` in `[1, 8]`, `65536 >= 8 * 1`, and `65536 * 3 = 196608 <= 1_048_576`.
4. Check `136 + 1837 + 16 == 1989 == len(file)`.
5. Check `revision = 4` in `[1, 2^53 - 1]` and `parent_hash != 0x00 * 32`; check `vault_id` UUIDv4 bits (`0x46` version nibble `4`, `0x9b` variant `10xx`).
6. Check local watermark (assuming `highest_seen_revision <= 3`, forward advance permitted).
7. Re-derive `key` with Argon2id using header parameters and `kdf_salt`.
8. Verify `XChaCha20-Poly1305.Open(key, aead_nonce, ciphertext, auth_tag, AAD = file[0..136])`.
9. Parse strict UTF-8 JSON (no duplicate keys); validate Schema v1; verify `plaintext.vault_id == header.vault_id` and `plaintext.revision == header.revision`. Zeroize `key` once session ends.

#### Step 5: Resulting `list_logins` Projection (Allowlist Copy)

Assuming the calling `agent_id` is `"a1b2c3d4-0000-4000-8000-000000000001"`, item `...1103` is excluded because `agent_access.enabled == false` (Section 6.1):

```json
[
  {"id":"11111111-1111-4111-8111-111111111101","label":"Utility Portal - Home","origins":["https://portal.example.com"],"account_identifier":"home-acct-001","tags":["utility","home"]},
  {"id":"11111111-1111-4111-8111-111111111102","label":"Utility Portal - Office","origins":["https://portal.example.com"],"account_identifier":"office-acct-002","tags":["utility","work"]}
]
```

No `password`, `notes`, `agent_access`, `allow_agents`, `deny_agents`, timestamps, or envelope fields appear in the projection.

### 10.2 Single-Byte Tamper Matrix

Flipping any single bit/byte anywhere in `vault.vmcp` fails verification and releases zero plaintext:

| Mutated Field | Byte Range | Detection Stage | Failure Mechanism | Plaintext Released? |
| --- | --- | --- | --- | :---: |
| `magic` | `[0..8)` | Parse-time (and AAD) | Fails magic check; even if bypassed, `AAD` mismatch breaks Poly1305 tag. | No |
| `format_version` | `[8..10)` | Parse-time (and AAD) | Rejected as unknown/unsupported version; `AAD` mismatch also breaks Poly1305 tag. | No |
| `flags` | `[10..12)` | Parse-time (and AAD) | Rejected as nonzero reserved flag; `AAD` mismatch also breaks Poly1305 tag. | No |
| `vault_id` | `[12..28)` | Structural / Watermark / AEAD | UUIDv4 check may reject invalid version/variant bits; any valid-looking mutation fails `AAD` Poly1305 verification (and plaintext binding). | No |
| `revision` | `[28..36)` | Structural / Watermark / AEAD | `0` or `> 2^53-1` fails parse; lower value triggers watermark rollback; any change fails `AAD` Poly1305 verification. | No |
| `parent_hash` | `[36..68)` | Structural / AEAD | All-zero when `rev > 1` fails parse; any mutation fails `AAD` Poly1305 verification. | No |
| `kdf_alg_id` / `kdf_version` / `kdf_reserved` | `[68..72)` | Parse-time (and AAD) | Rejected as unsupported algorithm/version or nonzero reserved field; `AAD` mismatch also breaks Poly1305 tag. | No |
| `kdf_m_cost` / `kdf_t_cost` / `kdf_p_cost` | `[72..84)` | Policy / KDF + AEAD | Out-of-bounds value fails floor/ceiling or combined `m * t <= 1_048_576` check; in-bounds mutation derives wrong `key` AND alters `AAD`, failing Poly1305 verification. | No |
| `kdf_salt` | `[84..100)` | KDF + AEAD | Derives completely different 32-byte `key` AND alters `AAD`; fails Poly1305 verification. | No |
| `aead_alg_id` / `aead_reserved` | `[100..104)` | Parse-time (and AAD) | Rejected as unsupported AEAD ID or nonzero reserved byte; `AAD` mismatch also breaks Poly1305 tag. | No |
| `aead_nonce` | `[104..128)` | AEAD | Alters HChaCha20 subkey, keystream, Poly1305 one-time key, AND `AAD`; fails Poly1305 verification. | No |
| `ciphertext_len` | `[128..136)` | Parse-time (and AAD) | Fails exact file-length check (`136 + L + 16 != len(file)`); even if padded, `AAD` mismatch fails Poly1305 verification. | No |
| `ciphertext` | `[136..136+L)` | AEAD | Fails constant-time Poly1305 tag verification over `AAD` + `ciphertext`. | No |
| `auth_tag` | `[136+L..152+L)` | AEAD | Fails constant-time Poly1305 tag equality check. | No |

### 10.3 Conflict State Machine Scenario Walkthroughs

Assume initial synced state on both Device A and Device B: `vault.vmcp` at `revision = 10` (`hash = H10`), local watermark on both devices `= (vault_id, 10, H10)`.

1. **Scenario 1 — Offline edit + remote edit (general divergence)**:
   - Device A edits while offline (targets `rev = 11`, `parent_hash = H10`).
   - Device B edits online and pushes `rev = 11` (`hash = H11`, `parent_hash = H10`).
   - Device A reconnects, runs `FETCH_HEAD`: sees remote `rev = 11 (H11) > base_rev = 10` while local edits are pending.
   - Transitions to `DIVERGED_EDITS`. Remote `H11` passes AEAD and watermark check (`11 > 10`); watermark advances to `(11, H11)`.
   - Entry-level classifier merges Device A's delta onto `H11`. If safe -> `AUTO_MERGED` -> `CLEAN_PUSH` writes `rev = 12` with `parent_hash = H11`. If unsafe -> `USER_GUIDED_CONFLICT` saves encrypted `vault.conflict-<random_hex>.vmcp` without overwriting `H11`.

2. **Scenario 2 — Simultaneous edit of different logins**:
   - Device A updates `label` and `password` on item `...1101` (base `rev = 10`).
   - Device B updates `password` on item `...1102` and pushes `rev = 11` (`H11`).
   - Device A attempts `CLEAN_PUSH` -> precondition fails (`headRevisionId` changed) -> `DIVERGED_EDITS`.
   - Classifier evaluates deltas: `...1101` modified only on A; `...1102` modified only on B (**Case A — disjoint `item.id`**).
   - Transitions to `AUTO_MERGED`, preserving both changes; `CLEAN_PUSH` writes `rev = 12` (`parent_hash = H11`, fresh 24B nonce). No data lost, no conflict copy required.

3. **Scenario 3 — Simultaneous edit of the same login**:
   - *Subcase 3a (secret/policy conflict)*: Device A rotates `password` on `...1101` while Device B independently rotates `password` (or toggles `agent_access.enabled`) on `...1101` and pushes `rev = 11` (`H11`).
     - `DIVERGED_EDITS` -> **Case C** detects differing `password`/`agent_access` on the same `id` -> `USER_GUIDED_CONFLICT`.
     - Remote `H11` is kept intact; Device A saves encrypted conflict copy `vault.conflict-<random_hex>.vmcp` and prompts the user to choose A's version, B's version, or keep both as distinct items.
   - *Subcase 3b (display-metadata-only edit, identical secrets and authorization fields)*: Both A and B edit `tags` / `label` on `...1101` with identical `password`, `notes`, `agent_access`, `origins`, and `account_identifier`.
     - **Case C** resolves deterministically by higher `updated_at` (tie-break: lexicographically greater `last_client_id`) -> `AUTO_MERGED` -> `CLEAN_PUSH` writes `rev = 12` (`parent_hash = H11`).

4. **Scenario 4 — Malicious server rollback to revision `N-1`**:
   - Device A previously synced `revision = 10` (`hash = H10`); local watermark is `(vault_id, 10, H10)`.
   - Compromised storage serves the authentic, validly signed `revision = 9` envelope (`H9`, passing AEAD verification).
   - On `FETCH_HEAD`, watermark check observes `remote.revision (9) < watermark.highest_seen_revision (10)`.
   - Transitions immediately to **`SUSPECTED_ROLLBACK`**.
   - Client fails closed, alerts the user showing local rev `10` vs. remote rev `9`, refuses to decrement the watermark, refuses to overwrite remote, and preserves local state.
   - *Same-revision equivocation variant*: If storage instead serves a different valid envelope `H10'` at `revision = 10`, the check `SHA-256(remote) != H10` likewise transitions to `SUSPECTED_ROLLBACK`.

5. **Scenario 5 — Remote `vault.vmcp` deletion with existing local watermark**:
   - Device A previously synced `revision = 10` (`hash = H10`); local watermark is `(vault_id, 10, H10)`.
   - Compromised storage deletes `vault.vmcp` from `appDataFolder`, returning HTTP 404 on `FETCH_HEAD`.
   - Because a local watermark exists, Device A transitions immediately to **`SUSPECTED_ROLLBACK`** (NOT first-run initialization). It alerts the user that the remote vault disappeared despite prior revision `10`, preserves the local encrypted cache and watermark, and requires explicit user action to restore from an export or intentionally re-initialize.

---

## 11. Open Questions and Decisions Pending Sign-Off

- **Argon2id defaults and combined cap**: Confirm `m_cost = 65536` KiB, `t_cost = 3`, `p_cost = 1`, per-parameter floor/ceiling, and the combined `kdf_m_cost * kdf_t_cost <= 1_048_576` DoS ceiling after Phase 2 WASM benchmarks across desktop and mobile browsers (Chrome, Firefox, Safari/iOS WebKit).
- **Argon2id `associated_data` construction (decided)**: Locked to RFC 9106 `associated_data` (`X = kdf_ad`) as the single normative v1 construction; the HKDF wrapper alternative is removed (switching constructions requires a `format_version` bump). Phase 2 implementation requirement: select a Rust/WASM Argon2id crate that exposes RFC 9106 `associated_data` support directly (not a runtime fallback).
- **Tombstone retention window**: Confirm whether 90 days is the right minimum retention window before offering optional tombstone compaction.
- **Dev loopback origin exception (decided)**: Closed for v1 — `https` is enforced unconditionally with no `http://` loopback exception (Section 5.6).
- **Drive `appDataFolder` conditional writes**: Verify in Phase 2 whether Google Drive v3 supports atomic `If-Match` / `headRevisionId` preconditions on `appDataFolder` uploads, or whether pre-write check + read-after-write verification is the primary fallback.
- **Same-item display-metadata LWW vs. strict prompt**: Confirm whether Case C display-metadata-only conflicts (identical `password`, `notes`, `agent_access`, `origins`, and `account_identifier`; only `label` or `tags` differ) should auto-merge via LWW or also require user confirmation when no common base snapshot is retained.
