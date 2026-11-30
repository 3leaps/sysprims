# ADR-0020: Host and Process Identifier Evidence Placement and Boundaries

> **Status**: Accepted
> **Date**: 2026-11-30
> **Authors**: sysprims maintainers
> **Supersedes**: none
> **Superseded by**: none

## Context

`3leaps/crucible` `v0.2.15` extends `contract: identity-evidence/v0` with four
additive profiles while leaving `report.schema.json` and
`profiles/native-process-observation/` byte-untouched:

- `profiles/host-identifier/` (`os-observation` host identifiers, base-tier
  composite, deny-list, and host comparison rules)
- `profiles/host-declaration/` (`declaration` off-host bare-claim host
  identifiers)
- `profiles/process-identifier/` (`os-observation` process incarnation
  identifiers)
- `profiles/process-declaration/` (`declaration` off-host process identifiers)

`sysprims` needs to implement these four profiles and the host comparator in
locked Rust and pure-Go (`CGO_ENABLED=0`) twins, plus a thin diagnostic CLI
print command, while preserving existing crate boundaries, dependency direction,
and supply-chain posture.

### Disambiguation of ADR-0018

Two distinct architecture decisions share the number `ADR-0018`:

- **Crucible ADR-0018** (*Multi-Language Commitment for Prims*, Profile B):
  requires locked Rust and pure-Go trees under one contract, one version, and
  one tag, with byte-identical canonical JSON, digests, and refusal codes driven
  by contract-authored vectors.
- **sysprims ADR-0018** ([Native Process Evidence Surfaces and Root Pure-Go
  Module](ADR-0018-native-process-evidence-and-root-go-module.md)): places
  portable evidence logic in `crates/sysprims-evidence` and Go `evidence/`, and
  live OS observation in `crates/sysprims-proc::observation` and Go
  `procobserve/`.

All specifications and records referencing either decision must cite it by full
title to avoid ambiguity.

## Decision

### 1. Workspace and Package Placement (Option A)

1. **Portable identifier logic, validation, and comparison** live in
   `crates/sysprims-evidence` (Rust) and root-module package `evidence/` (pure
   Go):
   - Remains `#![forbid(unsafe_code)]`, performs zero OS syscalls, and links
     zero asymmetric cryptography crates (`sha2` and `canonprims` only).
   - Owns host and process token derivation, per-source canonical-value
     validators and placeholder deny-list, privilege-invariant base-tier host
     composite construction, distinct `Observed*` vs. `Declared*` types (only
     `ObservedHostIdentifier` converts to a `HostScope` descriptor), report
     builders/validators, and `compare_host_identifiers`.
2. **Live OS host and process identifier collection** lives as sibling modules
   under `crates/sysprims-proc::observation` (Rust) and root-module package
   `procobserve/` (pure Go):
   - No third published Rust crate and no third Go package are introduced.
   - Preserves the strict dependency direction **`sysprims-proc ->
     sysprims-evidence`** (never the reverse) and the existing publish order in
     `config/release/publishable-crates.txt`.
   - Reads go through an injectable filesystem root / fixture seam so negative
     controls (missing files, `0400` inaccessible files, symlinks/FIFOs,
     placeholders, tampered inputs, raw-value leak checks) run deterministically
     without host mutation.
3. **Diagnostic CLI surface**:
   - `crates/sysprims-cli` adds a thin diagnostic subcommand that prints
     observation-only host identifier evidence as canonical JSON. No second Go
     CLI is added (per Crucible ADR-0018).

### 2. Identifier Semantics and Derivation Invariants

- **`Identifier.value` format**: `sha256:<64 lowercase hex>` across all four
  new profiles. Equality compares `(namespace, derivation {id, revision}, value)`
  together. `project_host_scope_urn` remains a separate session-profile
  projection. Any optional deterministic UUIDv8 display helper (`to_uuid_v8`)
  never replaces full `sha256:` digests in reports.
- **Preimage binds `derivation.id`**: preimages bind `derivation.id` (not the
  `profile.json` revision digest) so editorial documentation fixes do not rotate
  identifiers; algorithm changes require a new `derivation.id`.
- **Method-specific separation**: `os-observation` and `declaration` use
  separate profile schemas, separate `derivation.id` URNs, and separate
  NUL-terminated SHA-256 domain tags so observed and declared inputs cannot
  validate under each other's grammar or collide.
- **Privilege-invariant host composite**: defined over a fixed unprivileged base
  tier per platform (Linux `machine-id`, macOS `io-platform-uuid`), never
  silently degraded when unusable. Elevated (`dmi-product-uuid`, opt-in) and
  weak sources are emitted as separate per-source identifiers so root vs.
  unprivileged execution never alters the composite.
- **Process incarnation preimage**: `process-identifier` reuses
  `native-process-observation:v0`'s clock-domain-scoped `start_identity`
  projection (scoping Linux `/proc/<pid>/stat` start ticks to the observer's
  `time_namespace`, including `host-boottime` when `not-present`) rather than
  hashing raw start ticks directly. Its SHA-256 preimage binds the host scope
  via revision-independent framing over `(host_scope.namespace,
  host_scope.value, host_scope.derivation.id, host_scope.stability,
  host_scope.clone_behavior)` and omits `host_scope.derivation.revision`, so
  editorial `host-identifier` updates never rotate process tokens (while
  `project_host_scope_urn` remains untouched for `local-process-session:v0`).
- **Containers and continuity**: masked `/proc/sys` in OCI containers records
  `boot_id` as `inaccessible` without failing host collection when an accepted
  installation/container source is readable. `boot_id` is continuity metadata
  only and is never included in the stable host digest; a shared `machine-id` is
  never promoted to `device` stability. Existing fail-closed behavior in
  `native-process-observation:v0` is unchanged.

### 3. Platform Targets and `CGO_ENABLED=0` Parity

- The root Go module continues to build and pass under `CGO_ENABLED=0`
  (sysprims ADR-0018 and [ADR-0019](ADR-0019-retire-cgo-bindings-and-c-abi.md)).
- On macOS (`darwin/arm64`), both Rust and pure Go read `IOPlatformUUID` via
  `/usr/sbin/ioreg` invoked by absolute path with a scrubbed environment,
  bounded output, and strict single-line parsing, keeping both twins free of
  `unsafe` / IOKit cgo linkage and byte-identical on live collection.
- Claimed new-reader cells are `linux/amd64` and `darwin/arm64`. `linux/arm64`
  is claimed only with a native qualification receipt. Windows host and process
  identifier collection stays `unsupported` / reserved, with both twins agreeing
  on that absence. Existing `sysprims-proc::observation` target gates remain
  untouched so the release is strictly additive.

### 4. Corpus Pinning and Non-Goals

- `crates/sysprims-evidence/tests/identity-evidence-v0/` vendors the tagged
  `3leaps/crucible` `v0.2.15` corpus with `MANIFEST.json` verified by both Rust
  and pure-Go conformance suites.
- **Explicit non-goals for these observation-only and declaration profiles**:
  - Host and process identifiers are **not secrets, not authentication, and not
    proof of recency** (`collected_at` is a claimed timestamp).
  - Request-bound enrollment envelopes, replay protection, and asymmetric
    signature verification are out of scope for these profiles and for
    `sysprims-evidence` under this decision.

## Consequences

### Positive

- Zero new crates, zero new Go modules, zero new release tags, and zero new
  runtime dependencies in `sysprims-evidence`.
- Clean separation between portable, `#![forbid(unsafe_code)]` verification
  logic and OS-specific collection readers.
- Byte-identical Rust and pure-Go behavior verified against contract-authored
  `crucible` `v0.2.15` vectors and `scripts/evidence-crosscheck.sh`.

### Trade-offs

- macOS `IOPlatformUUID` collection spawns `/usr/sbin/ioreg` rather than calling
  IOKit via FFI/cgo, trading a short subprocess call for `CGO_ENABLED=0` parity
  and `#![forbid(unsafe_code)]`.
- Callers requiring request-bound enrollment envelopes, replay protection, or
  detached cryptographic verification must layer those controls above these
  observation-only and declaration profiles.
