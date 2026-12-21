# Release Notes

> **Note:** This file aggregates the latest 3 releases in reverse chronological order.
> For the complete release history, see `CHANGELOG.md`.
> For detailed release documentation, see `docs/releases/`.

---

## v0.7.1 - 2026-12-21

**Status:** 4-Way `identity-evidence-request/v0`, Cross-Language Parity (`proc`, `SignalManager`, TS `RecurrenceRule` / `runWithTimeout`), Packaging Expansion, and Unix Grace-Period Fix

v0.7.1 completes cross-language parity across Rust, pure Go, Python, and
TypeScript for `identity-evidence-request/v0`, `SignalManager`, and `proc`,
adds Python/TypeScript `identity-evidence/v0` and live `procobserve` bindings
plus TypeScript async `runWithTimeout` and RFC 5545 `RecurrenceRule`, expands
prebuilt wheel and Bun standalone packaging, and fixes Unix `sysprims-timeout`
grace-period early exit and `escalated` reporting.

### Highlights

- **4-way `identity-evidence-request/v0` and Python/TypeScript evidence + live observation**:
  - Full `identity-evidence-request/v0` builder, wire/value admission, digest
    and transcript derivations, `InMemoryReplayStore`, and custom replay store /
    signature verifier callbacks across Rust, pure Go, Python, and TypeScript.
  - Python and TypeScript bindings for `identity-evidence/v0` admission and
    comparison plus live OS `procobserve` collectors (`collect_host_identifier`,
    `collect_process_identifier`, `observe_process`, `build_observation_report`).
  - All 9 shared conformance corpora now run full 4-way vector suites (including
    62 `identity-evidence-request/v0` admission vectors and 194
    `identity-evidence/v0` vectors), backed by a 443-line byte-for-byte Rust/Go
    NDJSON CI crosscheck.
- **Pure-Go `proc` parity (`CGO_ENABLED=0`)**:
  - `ControllingTTY` (`ProcessOptions.IncludeControllingTTY`), `ProcessCwd`,
    `HostMemoryPressure`, `ProcessOptions.OmitCmdline`, and `ChildPids` in
    `github.com/3leaps/sysprims/proc`.
- **Python and TypeScript `SignalManager` & policy reducer**:
  - `SignalManager`, `SignalManagerReducer`, `SignalManagerPolicy`, and
    `SignalManagerError` backed by `sysprims_signal::manager` (36 shared
    reducer vectors).
- **TypeScript async `runWithTimeout` and RFC 5545 `RecurrenceRule`**:
  - Non-blocking async `runWithTimeout` plus full `RecurrenceRule`
    (`contract: recurrence/v0`) and `tzdbVersion` bindings.
- **Packaging and runtime support**:
  - Added `musllinux_1_2` (`x86_64`, `aarch64`) and `win_arm64` Python wheels
    (7 prebuilt wheel targets + sdist) and `bun build --compile` standalone
    TypeScript binary support.
- **Unix `sysprims-timeout` grace-period fix**:
  - Exits the post-signal grace period early once the containment process group
    is confirmed empty (including Linux zombie-reaped leaders) and accurately
    reports `TimeoutOutcome::TimedOut.escalated`.

### Upgrade Notes

- **Go (`proc` struct fields)**: `proc.ProcessOptions` and `proc.ProcessInfo`
  add new fields (`IncludeControllingTTY`, `OmitCmdline`, `ControllingTTY`);
  callers using keyed struct literals are unaffected.
- See `docs/releases/v0.7.1.md` for full conformance records, coordinates, and
  verification details.

---

## v0.7.0 - 2026-12-15

**Status:** Process Inspection Primitives (`sysprims-proc`), `ResourceUnavailable` Error Code, and Adoption Diagnostics

v0.7.0 adds five process-inspection primitives to `sysprims-proc` (Rust-first),
introduces `SysprimsError::ResourceUnavailable` (error code `9`) with
cross-language error-code mapping across Rust, Go, Python, and TypeScript, and
adds `ContainmentAdoptionError::os_error()` plus a native Windows Go `waitDrain`
regression test.

See `docs/releases/v0.7.0.md` for full highlights, conformance records, and
upgrade notes.

---

## v0.6.1 - 2026-12-14

**Status:** Dependency Refresh and Release/CI Hardening

Maintenance release replacing yanked Rust lockfile dependencies (`serde`,
`serde_core`, `serde_derive` `1.0.229 -> 1.0.230`; `pin-project-lite`
`0.2.18 -> 0.2.19`), dropping the cooled `serde_json` exception, and hardening
release/cross-language verification tooling (`Verify Root Cargo Package` on PRs,
transient `gh release download` retries in `release-integrity.mjs`, and
TypeScript `dist-test` freshness checks in `signal-crosscheck.sh`).

See `docs/releases/v0.6.1.md` for full details.
