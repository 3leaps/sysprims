# Release Notes

> **Note:** This file aggregates the latest 3 published releases in reverse
> chronological order. For the complete release history, see `CHANGELOG.md`.
> For detailed release documentation, see `docs/releases/`.

---

## v0.7.3 - 2026-12-23

**Status:** Cross-Platform Host Load & Pressure Snapshots, Linux Procfs Exit-Race Fixes, and `SignalManager` Parity

`v0.7.3` adds cross-platform host load, physical memory, pressure, and caller
Linux cgroup v2 snapshots (`host-load-snapshot/v1`) across Rust, pure Go
(`CGO_ENABLED=0`), Python, TypeScript/Bun, and the CLI; hardens Linux `/proc`
exit-race handling in `timeout` and `proc` while bringing Rust Unix containment
acquisition to parity with Go on unreaped zombie start times; and aligns
TypeScript and Python `SignalManager` shutdown callback-chain ordering and
handler validation with Rust and Go.

### Highlights

- **Cross-platform host load, memory, pressure, and Linux cgroup v2 snapshots (`host-load-snapshot/v1`)**:
  - Read-only collectors and fail-closed JSON wire parsers across Rust
    (`sysprims_proc::host_load`, `parse_host_load_snapshot_json`), pure Go
    (`proc.HostLoad`, `proc.ParseHostLoadSnapshotJSON` with `CGO_ENABLED=0`),
    Python (`sysprims.host_load`, `sysprims.parse_host_load_snapshot`),
    TypeScript (`hostLoad`, `parseHostLoadSnapshot`), and CLI
    (`sysprims host-load [--json]`), backed by
    `schemas/process/v1.0.0/host-load-snapshot.schema.json` and a 46-vector
    shared conformance corpus (`testdata/conformance/proc/host-load-v1.json`).
  - Collects `/proc/{loadavg,meminfo,pressure/*}` + caller cgroup v2 limits and
    usage on Linux, `sysctl` (`hw.logicalcpu`, `vm.loadavg`, `hw.memsize`,
    `kern.memorystatus_vm_pressure_level`) on macOS, and
    `GetActiveProcessorCount` + `GlobalMemoryStatusEx` on Windows, encoding
    64-bit byte and microsecond counters as canonical decimal strings.
- **Linux `/proc` exit-race hardening and Rust Unix zombie `start_time_unix_ms` parity**:
  - Skips vanished `ESRCH` processes and normalizes released `pgrp=-1` /
    `session=-1` `/proc/<pid>/stat` records during group completion snapshots
    (`sysprims-timeout` and pure-Go `timeout`), handles `ESRCH` and iterator
    errors in Linux `/proc/<pid>/fd` scans (`sysprims-proc` and pure-Go `proc`),
    and preserves kernel `start_time_unix_ms` for owned unreaped zombies during
    Rust Unix containment acquisition.
- **TypeScript and Python `SignalManager` parity and shutdown ordering**:
  - Chains `shutdown_complete` behind pending `on("term")` / `on("int")`
    delivery callbacks even when no `onShutdown` / `on_shutdown` hooks are
    registered, enforces `not_subscribed` and `unsupported_signal` checks in
    `SignalManager.on()`, and adds `[Symbol.dispose]()` on TypeScript
    `SignalManager`.
- **CI and release hygiene**:
  - Widens `.github/workflows/typescript-bindings.yml` PR path coverage, updates
    `GONEAT_VERSION` to `v0.6.12` and `goneat-tools-runner-glibc` to `v0.5.20`,
    and reports all set legacy `RELEASE_*` fetch variables together.

### Upgrade Notes

- **TypeScript and Python `SignalManager.on()`**: now rejects unsubscribed
  signal IDs with `SignalManagerError("not_subscribed", ...)` (and
  platform-unsupported signals with `"unsupported_signal"`), matching Rust and
  Go. Ensure any signal passed to `on()` is listed in policy `subscriptions`.
- **TypeScript and Python `SignalManager` shutdown ordering**: when no
  `onShutdown` / `on_shutdown` hooks are registered, `wait()` now waits for
  `on("int")` / `on("term")` delivery callbacks to complete before stopping.
- See `docs/releases/v0.7.3.md` for full conformance digests, coordinates, and
  verification details.

---

## v0.7.2 - 2026-12-22

**Status:** Cross-Language Parity, Windows Suspended-Job Go Timeouts, and Explicit Child Environments

> **Note:** `v0.7.1` was tagged on 2026-12-21; its Go modules are available from
> the Go module proxy, while crates.io, npm, PyPI, and GitHub Releases were not
> published. `v0.7.2` supersedes `v0.7.1` and includes every `v0.7.1` capability
> plus the pure-Go `timeout` containment, environment, and launch-observation
> improvements below.

`v0.7.2` brings Rust, pure Go (`CGO_ENABLED=0`), Python, and TypeScript/Bun
onto a unified feature and conformance baseline for identity evidence,
graceful signal handling, RFC 5545 recurrence, and timeouts; brings pure Go
level with Rust for `v0.7.0` process inspection; upgrades pure-Go `timeout`
with `EnvClear`, startup/completion evidence across errors, Unix post-spawn
launch observation, and fail-closed Windows suspended-Job containment; and
expands prebuilt deployment targets for Alpine Linux, Windows ARM64, and
standalone Bun binaries.

### Highlights

- **Pure-Go `timeout` containment, explicit child environments, and launch observation**:
  - Windows `RunWithTimeoutContext(GroupByDefault)` now spawns children
    suspended inside a prepared non-breakaway `KILL_ON_JOB_CLOSE` Job Object
    with a single-owner finite-wait loop (`ReliabilityGuaranteed`) and fails
    closed on Job setup/assignment failures (`Foreground` opts out).
  - `EnvClear bool` on `TimeoutConfig` and `SpawnContainedConfig`, Windows
    case-insensitive `mergeEnv`, and upfront `Env`/`Cwd` validation.
  - Go-only (`json:"-"`) `ChildState`, `Identity`, and `Completion` on
    `TimeoutResult` across normal exits, nonzero exits, timeouts, and
    post-spawn errors.
  - Caller-owned `TimeoutConfig.UnixLaunch chan<- UnixLaunchInfo` (`json:"-"`)
    for nonblocking post-spawn Unix `GroupByDefault` launch observation,
    preserving kernel `StartTimeUnixMS` for already-exited unreaped zombies.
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

- **Go Windows `RunWithTimeoutContext(GroupByDefault)`**: fails closed on Job
  creation/assignment/membership errors (`Foreground` opts out; Rust
  `run_with_timeout` on Windows still degrades to `best_effort`), resolves bare
  names as `.exe` on effective `PATH`, and passes the exact caller environment
  under `EnvClear` without implicit `SYSTEMROOT` injection.
- **Go `RunWithTimeoutContext` non-nil result on error**: callers must check
  `err != nil` before treating `TimeoutResult` as a schema-bound wire result.
- **Unix `sysprims-timeout` exit status and `escalated` flag**: a timed-out
  Unix child exiting on the initial signal during the grace period now reports
  `escalated: false` and `sysprims timeout --preserve-status` returns the
  initial signal's status (for example `143` for `SIGTERM`) where `v0.7.0`
  reported `escalated: true` and `137`.
- **Language parity scope (`proc`)**: controlling TTY, live CWD, direct child
  PIDs, host memory pressure, and `omit_cmdline` are available in Rust and pure
  Go in `v0.7.2`; they are not yet exposed in Python or TypeScript.
- See `docs/releases/v0.7.2.md` for full conformance records, coordinates, and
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
