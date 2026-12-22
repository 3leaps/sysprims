# Getting Started with Identity Evidence

`sysprims` `v0.7.2` exposes the core host/process identity evidence
(`identity-evidence/v0`), request envelope (`identity-evidence-request/v0`), and
live OS observation (`procobserve`) operations listed below across Rust, pure Go
(`CGO_ENABLED=0`), Python, and TypeScript/Bun. Rust and pure Go also expose
additional lower-level helpers (such as continuity handles,
`validate_provenance_dag`, `process_session_fit`, and `derive_*` functions).

Use this guide to understand what these primitives solve, their explicit trust
boundaries, and which APIs to call in each language.

## Why Use These Primitives?

When services, agents, or enrollment flows exchange host and process identity
facts across multiple languages, subtle parser and canonicalization differences
cause false rejections or silent replay bugs. `sysprims` solves that with:

- **Consistent canonical framing across four languages**: RFC 8785 canonical JSON
  (JCS) digests, strict UTC timestamp parsing, bounded wire decoding, and
  consistent normative refusal codes across Rust, pure Go, Python, and
  TypeScript (for the self-referential provenance DAG cycle case, Python and
  TypeScript enforce inner digest binding first and return
  `input-report-digest-mismatch`).
- **Fail-closed request admission**: Enforces size/depth caps, schema and shape
  checks, freshness windows, audience binding, binding-mode honesty, provenance
  DAG checks, and atomic dual-key replay protection (`(issuer, fresh_value)` and
  `(issuer, request_id)`).
- **Minimal supply chain**: Portable evidence logic forbids `unsafe` in Rust
  (`#![forbid(unsafe_code)]`), runs without cgo in Go (`CGO_ENABLED=0`), makes
  no runtime network calls, and links zero asymmetric cryptography crates.

## Explicit Boundaries and Non-Goals

Read these before designing security or attestation workflows on top of
`sysprims`:

- **Observation-only identifiers are not secrets or authentication**: Host and
  process identifiers produced by `collect_host_identifier`,
  `collect_process_identifier`, and `observe_process` are deterministic
  `sha256:` digests of OS-observed properties. They are not cryptographic
  credentials, not hardware attestation, and not proof of recency
  (`collected_at` is a claimed timestamp).
- **No bundled asymmetric cryptography**: `identity-evidence-request/v0`
  performs framing, digest derivation, transcript building, policy checks, and
  replay protection only. The default `crypto_profile_status` is
  `"not-selected"`, which refuses `bindings.session_key == "present"` requests
  with `request-session-key-unsupported`. When you enable a concrete proof suite,
  your application supplies a synchronous signature verifier callback.
- **No automatic network fetches**: Inner `input_reports` referenced by a
  request envelope are supplied locally by the caller.
- **Single-process built-in replay store**: `InMemoryReplayStore` enforces
  atomic dual-key claiming inside one process. Distributed or restart-safe
  services must supply a custom replay store callback backed by durable atomic
  storage.
- **Platform collector scope**: Live host and process identifier collection is
  implemented on Linux and macOS (`darwin/arm64` via `/usr/sbin/ioreg` with a
  scrubbed environment and bounded output). Windows host and process identifier
  collection is `unsupported` / reserved.

For architectural placement and derivation invariants, see
[ADR-0020: Host and Process Identifier Evidence](../decisions/ADR-0020-host-and-process-identifier-evidence.md).

## Key Limits and Constants

These limits and domain constants are enforced identically across Rust
(`sysprims-evidence`), Go (`evidence`), Python (`sysprims`), and TypeScript
(`@3leaps/sysprims`, via `evidenceConstants()`), except where noted:

| Constant / Limit                  | Value                                                  | Scope                                                                 |
| --------------------------------- | ------------------------------------------------------ | --------------------------------------------------------------------- |
| `MAX_REPORT_BYTES`                | `262144` (256 KiB)                                     | Inner `identity-evidence/v0` report wire budget                       |
| `MAX_JSON_DEPTH`                  | `16`                                                   | Inner report maximum JSON nesting depth                               |
| `MAX_REQUEST_BYTES`               | `327680` (320 KiB)                                     | Outer `identity-evidence-request/v0` wire budget                      |
| `MAX_REQUEST_JSON_DEPTH`          | `18`                                                   | Outer request maximum JSON nesting depth                              |
| `MAX_FRESH_VALUE_SECONDS`         | `300`                                                  | Maximum `expires_at - issued_at` lifetime                             |
| `MAX_FUTURE_SKEW_SECONDS`         | `5`                                                    | Maximum allowed future skew for `issued_at`                           |
| `MAX_INNER_PROVENANCE_RETRIEVALS` | `32`                                                   | Shared retrieval cap across `input_reports` (exported Rust & Go only) |
| `REQUEST_TRANSCRIPT_DOMAIN`       | `3leaps.identity-evidence-request.possession-proof.v0` | Domain tag for possession-proof transcripts                           |
| `PUBLIC_KEY_DIGEST_DOMAIN`        | `3leaps-public-key-digest-v0`                          | Domain prefix for `session_key.public_key_digest`                     |

## Cross-Language API Map

### 1. Live OS Observation (`procobserve` / `sysprims-proc::observation`)

| Operation                  | Rust (`sysprims_proc::observation`) | Pure Go (`procobserve`)    | Python (`sysprims`)          | TypeScript (`@3leaps/sysprims`) |
| -------------------------- | ----------------------------------- | -------------------------- | ---------------------------- | ------------------------------- |
| Collect host identifier    | `collect_host_identifier`           | `CollectHostIdentifier`    | `collect_host_identifier`    | `collectHostIdentifier`         |
| Collect process identifier | `collect_process_identifier`        | `CollectProcessIdentifier` | `collect_process_identifier` | `collectProcessIdentifier`      |
| Observe a live process     | `observe_process`                   | `ObserveProcess`           | `observe_process`            | `observeProcess`                |
| Wrap observation in report | `build_observation_report`          | `BuildObservationReport`   | `build_observation_report`   | `buildObservationReport`        |

Note: `collect_host_identifier` and `CollectHostIdentifier` operate on an
unprivileged base tier (`machine-id` on Linux, `IOPlatformUUID` on macOS) so
root and non-root execution produce the same composite identifier. Elevated
sources (such as Linux `dmi-product-uuid`) are opt-in and emitted separately.
Raw source values are never retained in returned payloads.

### 2. Report Admission and Comparison (`identity-evidence/v0`)

| Operation                   | Rust (`sysprims_evidence`)    | Pure Go (`evidence`)        | Python (`sysprims`)           | TypeScript (`@3leaps/sysprims`) |
| --------------------------- | ----------------------------- | --------------------------- | ----------------------------- | ------------------------------- |
| Admit raw JSON wire bytes   | `admit_report_bytes`          | `AdmitReportBytes`          | `admit_report_bytes`          | `admitReportBytes`              |
| Admit and validate report   | `admit_and_validate_report`   | `AdmitAndValidateReport`    | `admit_and_validate_report`   | `admitAndValidateReport`        |
| Compare host identifiers    | `compare_host_identifiers`    | `CompareHostIdentifiers`    | `compare_host_identifiers`    | `compareHostIdentifiers`        |
| Compare native observations | `compare_native_observations` | `CompareNativeObservations` | `compare_native_observations` | `compareNativeObservations`     |

### 3. Request Envelopes and Replay Protection (`identity-evidence-request/v0`)

| Operation                          | Rust (`sysprims_evidence`)              | Pure Go (`evidence`)                | Python (`sysprims`)                     | TypeScript (`@3leaps/sysprims`)     |
| ---------------------------------- | --------------------------------------- | ----------------------------------- | --------------------------------------- | ----------------------------------- |
| Admit raw request bytes            | `admit_request_bytes`                   | `AdmitRequestBytes`                 | `admit_request_bytes`                   | `admitRequestBytes`                 |
| Validate request shape             | `validate_request_shape`                | `ValidateRequestShape`              | `validate_request_shape`                | `validateRequestShape`              |
| Validate `fresh_value` token       | `is_valid_fresh_value_token`            | `IsValidFreshValueToken`            | `is_valid_fresh_value_token`            | `isValidFreshValueToken`            |
| Derive domain-separated key digest | `compute_public_key_digest`             | `ComputePublicKeyDigest`            | `compute_public_key_digest`             | `computePublicKeyDigest`            |
| Derive canonical request digest    | `compute_request_digest`                | `ComputeRequestDigest`              | `compute_request_digest`                | `computeRequestDigest`              |
| Build possession-proof transcript  | `build_possession_proof_transcript`     | `BuildPossessionProofTranscript`    | `build_possession_proof_transcript`     | `buildPossessionProofTranscript`    |
| Build canonical request envelope   | `build_identity_evidence_request`       | `BuildIdentityEvidenceRequest`      | `build_identity_evidence_request`       | `buildIdentityEvidenceRequest`      |
| Admit request from wire bytes      | `admit_identity_evidence_request`       | `AdmitIdentityEvidenceRequest`      | `admit_identity_evidence_request`       | `admitIdentityEvidenceRequest`      |
| Admit pre-parsed request value     | `admit_identity_evidence_request_value` | `AdmitIdentityEvidenceRequestValue` | `admit_identity_evidence_request_value` | `admitIdentityEvidenceRequestValue` |
| Built-in single-process store      | `InMemoryReplayStore::new()`            | `NewInMemoryReplayStore()`          | `InMemoryReplayStore()`                 | `new InMemoryReplayStore()`         |

## Quick Examples

### Collect a Host Identifier (Pure Go)

```go
package main

import (
    "fmt"

    "github.com/3leaps/sysprims/procobserve"
)

func main() {
    opts := procobserve.DefaultHostCollectionOptions()
    opts.Namespace = "example.com/fleet"

    collected, err := procobserve.CollectHostIdentifier(opts)
    if err != nil {
        panic(err)
    }
    if collected.Composite != nil {
        fmt.Println(collected.Composite.Value) // sha256:<64 lowercase hex>
    }
}
```

### Admit a Report and Check a Fresh-Value Token (Python)

```python
import sysprims

# Validate an issuer-supplied base64url fresh_value token before building a request
ok = sysprims.is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")

# Admit and canonicalize an observation-only report from wire bytes
# (replace with caller-supplied identity-evidence/v0 JSON bytes)
raw_report_bytes = b"..."
admitted = sysprims.admit_report_bytes(raw_report_bytes)
print(ok, admitted.digest)

# Single-process replay store for request admission tests or local services
store = sysprims.InMemoryReplayStore()
```

### Admit a Report and Create a Replay Store (TypeScript)

```typescript
import {
  admitReportBytes,
  InMemoryReplayStore,
  isValidFreshValueToken,
} from "@3leaps/sysprims";

const tokenOk = isValidFreshValueToken(
  "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
);
// Replace with caller-supplied identity-evidence/v0 JSON bytes
declare const rawReportBytes: Uint8Array;
const admitted = admitReportBytes(rawReportBytes);
const replayStore = new InMemoryReplayStore();
console.log(tokenOk, admitted.digest, Boolean(replayStore));
```

Note on container environments: when Linux `/proc/sys` is masked or
over-mounted inside an unprivileged container, `boot_id` is recorded as
`inaccessible` without failing host collection if a valid base-tier source
(such as `/etc/machine-id`) is readable; `collect_process_identifier` fails
closed with `procfs-confinement-violation` in that environment.

## Conformance and Differential Verification

All four languages are verified against shared contract-authored vectors:

- **`identity-evidence/v0`**: 194 vectors covering wire admission (`17`),
  examples (`14`), extra wire cases (`12`), report shape (`25`), report
  semantics (`54`), provenance DAG (`3`), host comparison (`11`), and native
  observation comparison (`58`).
- **`identity-evidence-request/v0`**: 62 admission vectors, `public_key_digest`
  and `present_request_transcript` derivation vectors, and 3 envelope examples.
- **Byte-for-byte differential CI**: `scripts/evidence-crosscheck.sh` checks
  canonical NDJSON equality between Rust and pure Go (`evidence`), plus live
  host and process observation parity on Linux and macOS.

## Related Documents

- [Capability Matrix and Evaluation Guide](capability-matrix.md)
- [Cross-Language Conformance](../standards/cross-language-conformance.md)
- [ADR-0020: Host and Process Identifier Evidence](../decisions/ADR-0020-host-and-process-identifier-evidence.md)
- [v0.7.2 Release Notes](../releases/v0.7.2.md)
