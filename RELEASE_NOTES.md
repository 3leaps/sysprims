# Release Notes

> **Note:** This file aggregates the latest 3 releases in reverse chronological order.
> For the complete release history, see `CHANGELOG.md`.
> For detailed release documentation, see `docs/releases/`.

---

## v0.7.1 - 2026-12-21

**Status:** Cross-Language Parity Across Rust, Pure Go, Python, and TypeScript/Bun

`v0.7.1` brings Rust, pure Go (`CGO_ENABLED=0`), Python, and TypeScript/Bun
onto a unified feature and conformance baseline for identity evidence,
graceful signal handling, RFC 5545 recurrence, and timeouts, brings pure Go
level with Rust for `v0.7.0` process inspection, and expands prebuilt
deployment targets for Alpine Linux, Windows ARM64, and standalone Bun
binaries.

### Highlights

- **Build, admit, and replay-protect identity evidence the same way in all four languages**:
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
- **Inspect TTYs, CWDs, children, memory pressure, and low-overhead snapshots in pure Go (`CGO_ENABLED=0`)**:
  - `ControllingTTY` (`ProcessOptions.IncludeControllingTTY`), `ProcessCWD`,
    `HostMemoryPressure`, `ProcessOptions.OmitCmdline`, and `ChildPIDs` in
    `github.com/3leaps/sysprims/proc`.
- **Add policy-driven graceful shutdown to Python and Node/Bun services**:
  - `SignalManager`, `SignalManagerReducer`, `SignalManagerPolicy`, and
    `SignalManagerError` backed by `sysprims_signal::manager` (36 shared
    reducer vectors).
- **Enforce non-blocking timeouts and deterministic RFC 5545 schedules in TypeScript/Bun**:
  - Async `runWithTimeout` plus full `RecurrenceRule` (`contract: recurrence/v0`)
    and `tzdbVersion` bindings backed by the embedded `2026e` TZDB bundle.
- **Deploy prebuilt binaries on Alpine Linux, Windows ARM64, and standalone Bun**:
  - Added `musllinux_1_2` (`x86_64`, `aarch64`) and `win_arm64` Python wheels
    (8 published wheels: 7 supported targets plus legacy `macosx_11_0_x86_64`,
    plus sdist) and `bun build --compile` standalone TypeScript binary support.
- **Return promptly on clean Unix `SIGTERM` timeout exits with accurate `escalated` status**:
  - Exits the post-signal grace period early once the containment process group
    is confirmed empty (including Linux zombie-reaped leaders) and accurately
    reports `TimeoutOutcome::TimedOut.escalated`.

### Upgrade Notes

- **Unix `sysprims-timeout` exit status and `escalated` flag**: A timed-out
  Unix child exiting on the initial signal during the grace period now reports
  `escalated: false` and `sysprims timeout --preserve-status` returns the
  initial signal's status (for example `143` for `SIGTERM`) where `v0.7.0`
  reported `escalated: true` and `137`.
- **Go (`proc` struct fields)**: `proc.ProcessOptions` and `proc.ProcessInfo`
  add new fields (`IncludeControllingTTY`, `OmitCmdline`, `ControllingTTY`);
  callers using keyed struct literals are unaffected.
- **Language parity scope (`proc`)**: Controlling TTY, live CWD, direct child
  PIDs, host memory pressure, and `omit_cmdline` are available in Rust and pure
  Go in `v0.7.1`; they are not yet exposed in Python or TypeScript.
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
