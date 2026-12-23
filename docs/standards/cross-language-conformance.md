# Cross-Language Conformance Vectors and Differential Testing

This standard documents how `sysprims` holds independent language
implementations (Rust and pure Go) and native bindings (Python/PyO3 and
TypeScript/napi-rs) to identical observable behavior using shared conformance
vectors and canonical JSON differential testing.

Because `sysprims` is the foundation layer for the `*prims` ecosystem, other
multi-language primitive libraries follow this same structure.

## Architectural Basis

- [ADR-0018](../decisions/ADR-0018-native-process-evidence-and-root-go-module.md):
  Establishes RFC 8785 Canonical JSON (JCS, via `canonprims`) and
  byte-for-byte Rust/Go differential crosschecks for the pure-Go root module.
- [ADR-0019](../decisions/ADR-0019-retire-cgo-bindings-and-c-abi.md):
  Retires cgo/C-ABI bindings in favor of pure-Go (`CGO_ENABLED=0`) twins held
  to Rust behavior by shared conformance vectors under `testdata/conformance/`.
- [ADR-0020](../decisions/ADR-0020-host-and-process-identifier-evidence.md):
  Extends the same JCS differential pattern to Crucible-backed evidence corpora.
- [Quality Gates](quality-gates.md):
  Makes cross-language conformance a merge-blocking CI gate.

## The Four-Part Pattern (Worked Example: `timeout`)

The `timeout` domain demonstrates the full four-language pattern end to end.

### 1. Single Source of Truth: `testdata/conformance/timeout/vectors.json`

A single language-neutral JSON file defines every shared behavioral contract:

- **Schema URIs (`schemas`):** Every language must export the exact same
  versioned schema identifiers.
- **Deterministic negative/validation cases (`terminate_tree_validation_cases`,
  `spawn_contained_validation_cases`):** Inputs that must fail closed before
  spawning or signaling (for example PID `0`, PID `> i32::MAX`, signal `0` or
  `99`, empty `argv`, or an environment key containing `=`). Assertions check
  canonical error-category slugs (`invalid_argument`, `not_found`,
  `permission_denied`, `not_supported`, etc.) rather than OS-specific message
  text.
- **OS-aware live lifecycle cases (`containment_lifecycle_cases`):** End-to-end
  spawn, wait, terminate, and deadline cases with `expected_unix` and
  `expected_windows` expectations (plus optional `argv_windows` when command
  lines differ by OS). Output rows record only deterministic contract fields
  (`handle_state`, `leader_status`, `tree_kill_reliability`,
  `boundary_strength`, `exited`, `timed_out`) and omit non-deterministic fields
  such as PIDs or timestamps.

### 2. One Thin Runner per Language Emitting JCS NDJSON

Each language executes the same `vectors.json` and emits one RFC 8785
JCS-canonicalized JSON line per vector:

| Layer                     | Runner                                                  | Canonicalizer                                        |
| ------------------------- | ------------------------------------------------------- | ---------------------------------------------------- |
| Rust (reference)          | `crates/sysprims-timeout/examples/timeout-diff.rs`      | `canonprims-json`                                    |
| Pure Go (`CGO_ENABLED=0`) | `timeout/internal/difftool/main.go`                     | `github.com/3leaps/canonprims/canon`                 |
| TypeScript (N-API)        | `bindings/typescript/sysprims/test/containment.test.ts` | Deterministic key-sorted JSON (`TIMEOUT_NDJSON_OUT`) |
| Python (PyO3)             | `bindings/python/tests/test_sysprims.py`                | Deterministic key-sorted JSON (`TIMEOUT_NDJSON_OUT`) |

Using canonical JCS NDJSON means agreement is verified with a simple byte
comparison (`cmp -s rust.ndjson go.ndjson`), and any behavioral drift produces
an immediate line-by-line `diff -u`.

### 3. Crosscheck Script + Out-of-Tree Pure-Go Verification

Each domain has a runnable crosscheck script under `scripts/` (for `timeout`,
`scripts/containment-crosscheck.sh`) that performs two checks:

1. **Byte-for-byte differential check:** Runs the Rust, Go, and (when built)
   TypeScript runners against `testdata/conformance/timeout/vectors.json` and
   fails if any byte differs.
2. **Standalone pure-Go out-of-tree check:** Copies only `go.mod`, `go.sum`,
   and the Go packages (no `go.work`, no Rust workspace) into a temporary
   directory, runs `GOWORK=off CGO_ENABLED=0 go test`, and cross-compiles for
   `linux/amd64`, `darwin/arm64`, and `windows/amd64`. This guarantees the Go
   module stays genuinely standalone and cgo-free.

### 4. CI Matrix Enforcement and No-Skip Discipline

`.github/workflows/ci.yml` runs the crosscheck scripts and pure-Go test suites
across Linux, macOS, and Windows (x64 and arm64).

The standalone Go CI gate rejects any `--- SKIP` output from verbose `go test`.
Platform-specific tests therefore belong in build-tagged files
(`*_unix_test.go`, `*_windows_test.go`) rather than runtime `t.Skip(...)` calls,
so OS coverage cannot silently degrade.

## Conformance Suites in `sysprims`

| Domain                         | Vectors / Corpus                                                                                                                | Crosscheck Script                                                                                                                                                                                                                                                                |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signal`                       | `testdata/conformance/signal/vectors.json`                                                                                      | `scripts/signal-crosscheck.sh`                                                                                                                                                                                                                                                   |
| `signal-manager`               | `testdata/conformance/signal-manager/reducer.vectors.json` (36 vectors)                                                         | Per-language reducer runners across Rust, pure Go, Python, and TypeScript                                                                                                                                                                                                        |
| `session`                      | `testdata/conformance/session/vectors.json`                                                                                     | `scripts/session-crosscheck.sh`                                                                                                                                                                                                                                                  |
| `timeout`                      | `testdata/conformance/timeout/vectors.json`                                                                                     | `scripts/containment-crosscheck.sh`                                                                                                                                                                                                                                              |
| `proc`                         | `testdata/conformance/proc/vectors.json` (13 vectors) + `testdata/conformance/proc/host-load-v1.json` (46 vectors; 59 combined) | `scripts/proc-crosscheck.sh` + per-language `host-load-v1` runners across Rust, pure Go, Python, and TypeScript                                                                                                                                                                  |
| `identity-evidence/v0`         | `crates/sysprims-evidence/tests/identity-evidence-v0/` + `parity-cases.json` (194 vectors)                                      | `scripts/evidence-crosscheck.sh`                                                                                                                                                                                                                                                 |
| `identity-evidence-request/v0` | `crates/sysprims-evidence/tests/identity-evidence-request-v0/` (62 admission vectors, derivations, 3 examples)                  | `scripts/evidence-crosscheck.sh`                                                                                                                                                                                                                                                 |
| `recurrence`                   | Crucible `recurrence/v0` corpus                                                                                                 | `scripts/recurrence-crosscheck.sh`                                                                                                                                                                                                                                               |
| `catalog`                      | Crucible `process-catalog/v0` vectors (`testdata/conformance/catalog/process-catalog-v0/vectors`)                               | Per-language runners: `crates/sysprims-catalog/tests/process_catalog_vectors.rs`, `catalog/catalog_test.go`, `bindings/python/tests/test_sysprims.py`, `bindings/typescript/sysprims/test/catalog.test.ts`; `scripts/gen-process-catalog.py --check` guards the generated tables |

## Updating Vectors When Adding or Changing Functionality

When a PR adds a new cross-language capability, tightens validation, or lifts a
platform restriction (for example enabling Windows creation-owned containment):

1. **Update the shared vector file in the same PR.**
   - Add negative/boundary cases for every new validation rule (for example
     `env-key-with-equals` in `testdata/conformance/timeout/vectors.json`).
   - Update `expected_windows` / `expected_unix` (and add `argv_windows` if
     needed) when a platform transitions from `not_supported` to `ok`.
   - Keep vector rows deterministic: assert error categories and contract
     enums, never raw OS strings, wall-clock timestamps, or live PIDs.
2. **Forward any new vector fields in all runners.**
   - Update Rust (`examples/*-diff.rs`), Go (`*/internal/difftool/main.go`),
     TypeScript (`bindings/typescript/sysprims/test/*.test.ts`), and Python
     (`bindings/python/tests/test_sysprims.py`) together so no runner silently
     ignores a new field.
   - If the vector count changes, update any line-count assertion in Go
     conformance unit tests (for example `TestTimeoutConformanceVectors` in
     `timeout/timeout_test.go`).
3. **Verify locally before pushing.**
   - Rebuild local native bindings when Rust FFI/managed behavior changes so
     TypeScript/Python conformance runs against the current implementation.
   - Run the affected `scripts/*-crosscheck.sh`, `make go-test`, and cross-OS
     `go vet` (`linux/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`).
4. **Record updated vector digests in release notes.**
   - When cutting a release, update the SHA-256 conformance record table in
     `docs/releases/vX.Y.Z.md` for any modified `testdata/conformance/*/vectors.json`
     file (following the format in `docs/releases/v0.5.0.md` and
     `docs/releases/v0.5.2.md`).

## Related Documents

- [Quality Gates](quality-gates.md)
- [Schema Validation Policy](schema-validation-policy.md)
- [Architecture Overview](../architecture/sysprims-architecture-overview.md)
- [ADR-0018](../decisions/ADR-0018-native-process-evidence-and-root-go-module.md)
- [ADR-0019](../decisions/ADR-0019-retire-cgo-bindings-and-c-abi.md)
