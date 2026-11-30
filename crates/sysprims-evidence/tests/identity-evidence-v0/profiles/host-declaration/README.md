# Host Declaration Profile (`host-declaration:v0`)

- **Status:** `draft`
- **Profile ID:** `urn:3leaps:identity-evidence:host-declaration:v0`
- **Evidence method:** `declaration`
- **Evidence schema:** [`evidence.schema.json`](evidence.schema.json) (`https://schemas.3leaps.dev/identity-evidence/v0/profiles/host-declaration/evidence.schema.json`)

> **Identifiers are not secrets, not authentication, and not proof of recency.**
> An identifier is not a secret, not authentication, and not proof that the
> collection is recent. `collected_at` is a claimed timestamp. A declaration
> file never proves itself: the host cannot validate it, and on a shared-account
> host any neighbor can copy it. Replay protection and request binding belong to
> a separate later request contract, not to `identity-evidence/v0`.

## Scope and boundaries

This profile defines an observation-only `identity-evidence/v0` bare-claim
payload for hosts or remote target resources where local OS probing cannot run
(for example, locked hosted sandboxes or external managed services).

- **Method separation:** This profile is valid **only** for evidence records
  with `method: "declaration"`. It MUST NOT be accepted where
  `method: "os-observation"` or `host-identifier:v0` is required. Its payload
  schema is structurally disjoint from `host-identifier:v0`.
- **Observation-only reports:** Reports emitting this profile MUST omit
  `evaluator` and carry `assessments: []`. Minting an
  `identity-binding: declared` assessment still requires an explicit
  `evaluator`.
- **Collector vs. subject separation:** `collector.role` is fixed to
  `"operator-side"`, naming the off-host authoring tool or pipeline as collector
  and the host only as subject so the two are never confused.
- **Lifecycle metadata:** Derived identifiers under this profile MUST carry
  `stability: "unknown"` and `clone_behavior: "copyable"`. They cannot satisfy
  `ObservedHostScope` or strict host/process comparison.

## Declared properties

`declared_properties` is a closed object requiring at least `platform` and
`host_name` (or resource coordinate), with optional `account_or_project`,
`region`, and `labels` (string-to-string map, max 32 entries).

**Reject-not-trim rule:** Every string key and value in `declared_properties`
(including `labels` keys and values) MUST be non-empty well-formed UTF-8 with
no NUL (`\u0000`) bytes and no leading or trailing whitespace. Untrimmed strings
and NUL bytes MUST be **rejected** (`invalid-declared-property`), never silently
trimmed before RFC 8785 JCS serialization.

## Derivation rule (`urn:3leaps:identity-evidence:host-declaration-token:v0`)

Serialize `declared_properties` to RFC 8785 canonical JSON (`jcs_bytes`, using
strict RFC 8785 UTF-16 code-unit key ordering), then derive the scoped
identifier using NUL-terminated ASCII domain separation and `u32_be` length
framing:

```text
token = SHA-256(
  "3leaps.identity-evidence.host-declaration.v0\0"
  || u32_be(len(namespace))      || namespace
  || u32_be(len(derivation_id))  || derivation_id
  || u32_be(len(jcs_bytes))      || jcs_bytes
)
identifier.value = "sha256:" || lowercase_hex(token)
```

Preimages bind `derivation.id`, **not** `derivation.revision`. Because the
domain tag (`3leaps.identity-evidence.host-declaration.v0\0`) and `derivation.id`
are distinct from `host-identifier:v0`, a declaration can never hash to an
observed host token.
