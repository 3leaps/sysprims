# Process Declaration Profile (`process-declaration:v0`)

- **Status:** `draft`
- **Profile ID:** `urn:3leaps:identity-evidence:process-declaration:v0`
- **Evidence method:** `declaration`
- **Evidence schema:** [`evidence.schema.json`](evidence.schema.json) (`https://schemas.3leaps.dev/identity-evidence/v0/profiles/process-declaration/evidence.schema.json`)

> **Identifiers are not secrets, not authentication, and not proof of recency.**
> An identifier is not a secret, not authentication, and not proof that the
> collection is recent. `collected_at` is a claimed timestamp. A declaration
> file never proves itself or detects restarts on its own: a declared process
> identifier changes **only** when the caller supplies changed declared
> incarnation inputs (such as a new launcher session ID, container invocation
> ID, or start timestamp). A static service or workload label alone yields a
> static token and cannot detect restarts. Replay protection and request binding
> belong to a separate later request contract, not to `identity-evidence/v0`.

## Scope and boundaries

This profile defines an observation-only `identity-evidence/v0` bare-claim
payload for workloads or processes where local OS process probing cannot run.

- **Method separation:** Valid **only** for evidence records with
  `method: "declaration"`. It MUST NOT be accepted where
  `method: "os-observation"` or `process-identifier:v0` is required. Its payload
  schema is structurally disjoint from `process-identifier:v0`.
- **Observation-only reports:** Reports emitting this profile MUST omit
  `evaluator` and carry `assessments: []`. Minting an
  `identity-binding: declared` assessment still requires an explicit
  `evaluator`.
- **Collector vs. subject separation:** `collector.role` is fixed to
  `"operator-side"`, naming the off-host authoring tool or launcher as collector
  and the process only as subject.
- **Lifecycle metadata:** Derived identifiers under this profile MUST carry
  `stability: "unknown"` and `clone_behavior: "copyable"`.

## Declared properties

`declared_properties` is a closed object requiring `workload_name` and
`incarnation_ref` (an explicit caller-supplied incarnation input such as a
launcher session ID, container invocation ID, or start timestamp), with optional
`host_identifier_ref` (string), `started_at` (RFC 3339 whole-second UTC), and
`labels` (string-to-string map, max 32 entries).

**Reject-not-trim rule:** Every string key and value in `declared_properties`
(including `labels` keys and values) MUST be non-empty well-formed UTF-8 with
no NUL (`\u0000`) bytes and no leading or trailing whitespace. Untrimmed strings
and NUL bytes MUST be **rejected** (`invalid-declared-property`), never silently
trimmed before RFC 8785 JCS serialization.

## Derivation rule (`urn:3leaps:identity-evidence:process-declaration-token:v0`)

Serialize `declared_properties` to RFC 8785 canonical JSON (`jcs_bytes`, using
strict RFC 8785 UTF-16 code-unit key ordering), then derive the scoped
identifier:

```text
token = SHA-256(
  "3leaps.identity-evidence.process-declaration.v0\0"
  || u32_be(len(namespace))      || namespace
  || u32_be(len(derivation_id))  || derivation_id
  || u32_be(len(jcs_bytes))      || jcs_bytes
)
identifier.value = "sha256:" || lowercase_hex(token)
```

Preimages bind `derivation.id`, **not** `derivation.revision`. The domain tag
(`3leaps.identity-evidence.process-declaration.v0\0`) and `derivation.id` are
distinct from `process-identifier:v0` and `host-declaration:v0`, preventing
cross-method and cross-subject collisions.
