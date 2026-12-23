# Capability Matrix and Evaluation Guide

This guide helps engineers evaluate `sysprims` `v0.7.3` across Rust, pure Go
(`CGO_ENABLED=0`), Python, and TypeScript/Bun on Linux, macOS, and Windows. It
records both where the four language surfaces share verified parity and where
platform or language differences remain.

For release highlights, upgrade notes, and artifact coordinates, see
[v0.7.3 release notes](../releases/v0.7.3.md). For platform target triples and
published package formats, see the
[Platform Support Matrix](../standards/platform-support.md).

## Which Surface Should I Choose?

| Use Case                                                         | Recommended Surface                                                       | Key Benefit                                                                                             |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Shell scripts, CI runners, one-off host triage                   | `sysprims` CLI (static/prebuilt release archive)                          | Zero runtime dependencies; JSON/table output; exit codes `124` / `125` / `126` / `127` / `128+N`        |
| Rust apps, supervisors, or companion crates                      | `sysprims-{catalog,core,evidence,signal,session,proc,timeout,recurrence}` | Direct crate embedding; MIT/Apache-2.0; zero GPL dependencies                                           |
| Go services, agents, or cross-compiled binaries                  | `github.com/3leaps/sysprims` + `github.com/3leaps/sysprims/go/recurrence` | Pure Go (`CGO_ENABLED=0`); no C toolchain or prebuilt `.a` libraries; fail-closed Windows Job `timeout` |
| Python >= 3.10 automation, test harnesses, or services           | `sysprims` on PyPI (`cp310-abi3` wheels + sdist)                          | Prebuilt wheels for Linux glibc/musl, macOS arm64, Windows x64/arm64 (plus legacy macOS x64)            |
| Node.js >= 18 or Bun >= 1.3 services and standalone CLI binaries | `@3leaps/sysprims` on npm (lazy N-API addon)                              | Non-blocking async `runWithTimeout` and `spawnContained`; supports `bun build --compile`                |

## Cross-Language Capability Matrix (`v0.7.3`)

Status key:

- **Yes**: Implemented and verified in this surface.
- **No**: Not yet exposed in this surface.
- **N/A**: Not applicable to this surface.

| Capability                                                                                                                                                       | Rust | Pure Go | Python | TypeScript  | Notes                                                                                                                                                                                                                 |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ------- | ------ | ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `timeout` runner (`run_with_timeout` / `RunWithTimeoutContext` / `runWithTimeout`)                                                                               | Yes  | Yes     | Yes    | Yes (async) | See Windows fail-closed vs `best_effort` boundary below                                                                                                                                                               |
| Owned contained spawn (`spawn_contained_spec` / `SpawnContained` / `spawn_contained` / `spawnContained`)                                                         | Yes  | Yes     | Yes    | Yes         | Unix: `guaranteed` + `cooperative_group`. Windows: `guaranteed` + `kernel_enforced_job`                                                                                                                               |
| Go `timeout` runner `EnvClear`, `TimeoutResult.{ChildState,Identity,Completion}`, `UnixLaunch`                                                                   | No   | Yes     | No     | No          | Go `timeout` runner additions in `v0.7.2` (Rust has `ContainedSpawnSpec.env_clear` for managed spawn); `SpawnContainedConfig.EnvClear`, `TimeoutConfig.UnixLaunch`, and Go-only `TimeoutResult` fields are `json:"-"` |
| Unix early grace-period exit on empty containment group                                                                                                          | Yes  | No      | Yes    | Yes         | Landed in `sysprims-timeout` (shared by CLI, Python, and TypeScript); reports `escalated: false`                                                                                                                      |
| `signal` dispatch & PID validation (`kill`, `terminate`, `force_kill`, batch ops)                                                                                | Yes  | Yes     | Yes    | Yes         | Shared `signal` conformance vectors; Windows maps TERM/KILL to `TerminateProcess`, INT best-effort                                                                                                                    |
| `SignalManager` & pure policy reducer                                                                                                                            | Yes  | Yes     | Yes    | Yes         | 36 shared `reducer.vectors.json` conformance vectors; policy-driven subscriptions, grace, and double-tap                                                                                                              |
| Process catalog (`contract: process-catalog/v0`)                                                                                                                 | Yes  | Yes     | Yes    | Yes         | Read-only signal and exit-code lookup tables; `sysprims-catalog` is `no_std` with zero dependencies                                                                                                                   |
| `session` (`setsid`, `nohup`, `self_getpgid`, `self_getsid`)                                                                                                     | Yes  | Yes     | Yes    | Yes         | Unix session/group primitives; POSIX-only operations fail with `NotSupported` on Windows                                                                                                                              |
| `proc` core (`snapshot`/`process_list`, `get_process`, `ancestors`, `descendants`, `kill_descendants`*, `guard_step`, `listening_ports`, `list_fds`, `wait_pid`) | Yes  | Yes     | Yes    | Yes         | Opt-in `include_env` and `include_threads`; `lifetime` and `monitor` CPU modes (*`kill_descendants` is composed in CLI/bindings rather than exported as a standalone Rust library function)                           |
| Host load & pressure snapshot (`host_load` / `HostLoad` / `hostLoad` / `sysprims host-load`)                                                                     | Yes  | Yes     | Yes    | Yes         | Read-only `host-load-snapshot/v1`; canonical decimal strings for 64-bit counters; separate host vs caller Linux cgroup v2 observations; shared `host-load-v1.json` conformance corpus                                 |
| `proc` `v0.7.0` primitives (`controlling_tty`, `process_cwd`, `host_memory_pressure`, `omit_cmdline`, `child_pids`)                                              | Yes  | Yes     | No     | No          | Available in Rust and pure Go (`CGO_ENABLED=0`) in `v0.7.2`; not yet exposed in Python or TypeScript                                                                                                                  |
| Recurrence rules (`contract: recurrence/v0`)                                                                                                                     | Yes  | Yes     | Yes    | Yes         | Embedded IANA TZDB `2026e` (446 zones); ignores host `TZ`/`ZONEINFO`; see [Recurrence rules](../recurrence.md)                                                                                                        |
| `identity-evidence/v0` core admission, validation, and comparison                                                                                                | Yes  | Yes     | Yes    | Yes         | Listed core operations in all four languages (194 shared vectors); Rust and Go also expose additional helpers (continuity handles, `validate_provenance_dag`, `process_session_fit`, `derive_*`)                      |
| `identity-evidence-request/v0` builder, admission, replay store                                                                                                  | Yes  | Yes     | Yes    | Yes         | 62 admission vectors + derivations + 3 examples; zero bundled asymmetric crypto (caller supplies verifier); Rust and Go also expose lower-level helpers                                                               |
| Live OS observation (`procobserve` / `sysprims-proc::observation`)                                                                                               | Yes  | Yes     | Yes    | Yes         | `collect_host_identifier`, `collect_process_identifier`, `observe_process`, `build_observation_report`                                                                                                                |

## Key Honest Boundaries and Non-Parity Notes

Review these differences before relying on cross-language or cross-OS behavior:

### 1. Windows `GroupByDefault` Timeout: Go vs Rust

Fail-closed suspended Windows Job Object startup for the `timeout` runner
applies to **pure Go** in `v0.7.2`, not yet to Rust:

- **Pure Go `timeout.RunWithTimeoutContext(GroupByDefault)`**:
  - Fails closed before user code executes if Job creation,
    `AssignProcessToJobObject`, or `IsProcessInJob` verification fails.
  - Uses `CREATE_SUSPENDED`, non-breakaway `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
    `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` explicit stdio, and `ResumeThread` with
    a single-owner finite-wait loop (`ReliabilityGuaranteed`).
  - Resolves bare program names as `.exe` against effective `PATH` only (not
    `PATHEXT`). Pass a full path or use `Grouping: Foreground` for `.cmd`/`.bat`
    shims.
  - Under `EnvClear: true`, passes the exact caller environment without implicit
    `SYSTEMROOT` injection. Supply `SystemRoot` (and an absolute executable path
    when `PATH` is omitted) if the child requires them.
  - Returns a non-nil `*TimeoutResult` with diagnostic `ChildState`
    (`not_started`, `started`, `indeterminate`), `Identity`, and `Completion`
    even when `err != nil`; always check `err != nil` before treating wire
    fields as schema-bound output.
- **Rust `sysprims_timeout::run_with_timeout(GroupByDefault)`** (and Python
  `run_with_timeout` / TypeScript async `runWithTimeout` which call it):
  - Reports `unproven` on Windows when Job assignment succeeds and degrades to
    `best_effort` when Job creation or assignment fails (it never reports
    `guaranteed`). `tree_kill_reliability` is present only on timed-out results
    (`TimeoutOutcome::Completed` carries no reliability field, so a failed Job
    assignment on a run that finishes before the deadline is not surfaced).
- **Managed / owned containment** (`spawn_contained_spec`, `SpawnContained`,
  `spawn_contained`, `spawnContained`):
  - Fails closed on both Unix (`guaranteed` + `cooperative_group`) and Windows
    (`guaranteed` + `kernel_enforced_job`, suspended Job spawn with
    `IsProcessInJob` verification) across all four languages.

See [ADR-0003: Group-by-Default](../decisions/ADR-0003-group-by-default.md) for
the full decision matrix.

### 2. What `guaranteed` Means on Unix vs Windows

- On **Unix**, `guaranteed` means race-free spawn-time session acquisition via
  a sealed `setsid` receipt and retained group-signaling eligibility
  (`boundary_strength: "cooperative_group"`). A POSIX process group is
  cooperative containment: descendants that later call `setsid` or double-fork
  can leave it.
- On **Windows**, creation-owned Job assignment before `ResumeThread` reports
  `boundary_strength: "kernel_enforced_job"` using
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` without breakaway flags.
- PID-only compatibility APIs (`terminate_tree` / `TerminateTree`,
  `spawn_in_group` / `SpawnInGroup`) carry no sealed receipt and report
  `best_effort` (and `spawn_in_group` fails closed on Windows).

### 3. Platform-Specific Behavior for `proc` and `procobserve`

| Feature                                     | Linux                                                   | macOS                                                                                                                  | Windows                                                              |
| ------------------------------------------- | ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Controlling TTY (Rust & Go)                 | `/proc/[pid]/stat`                                      | `e_tdev` (Rust `devname_r`; Go `/dev` `lstat`)                                                                         | `Unsupported`                                                        |
| Process CWD (Rust & Go)                     | `/proc/[pid]/cwd`                                       | `PROC_PIDVNODEPATHINFO`                                                                                                | Self-PID only (`NotSupported` external PIDs)                         |
| Host memory pressure (Rust & Go)            | `NotSupported`                                          | `kern.memorystatus_vm_pressure_level`                                                                                  | `NotSupported`                                                       |
| Host load & pressure (`host_load` / 4-lang) | `/proc/{loadavg,meminfo,pressure/*}` + caller cgroup v2 | `sysctl` (`hw.logicalcpu`, `vm.loadavg`, `hw.memsize`, `kern.memorystatus_vm_pressure_level`; `available_bytes: null`) | `GlobalMemoryStatusEx`, `GetActiveProcessorCount` (`load_avg: null`) |
| Direct child PIDs (Rust & Go)               | `/proc`                                                 | Rust `libproc`; Go raw `proc_info`                                                                                     | Toolhelp32                                                           |
| `omit_cmdline` (Rust & Go)                  | Skips `/proc/[pid]/cmdline`                             | Skips argv reads                                                                                                       | Skips argv reads                                                     |
| Open file descriptors (`list_fds`)          | `/proc/[pid]/fd`                                        | Best-effort                                                                                                            | Not supported                                                        |
| Host/process ID collection (`procobserve`)  | `/etc/machine-id`, `/proc`                              | `/usr/sbin/ioreg` (`IOPlatformUUID`)                                                                                   | Unsupported / reserved                                               |

Note: combining `omit_cmdline` with `include_env` is rejected on all platforms.
For `host-load-snapshot/v1`, standalone JSON Schema validation checks structure,
types, and platform-conditional field nulls, while the strict wire parsers
(`parse_host_load_snapshot_json`, `proc.ParseHostLoadSnapshotJSON`,
`sysprims.parse_host_load_snapshot`, and `parseHostLoadSnapshot`) additionally
enforce duplicate-key refusal, `memory.available_bytes <= memory.total_bytes`,
and at least one concrete host or cgroup observation per snapshot.

### 4. Identity Evidence Is Not Bundled Cryptography

`identity-evidence/v0` and `identity-evidence-request/v0` provide canonical
RFC 8785 framing, strict schema/wire admission, digest and transcript
derivation, provenance DAG checks, and atomic dual-key replay protection with
zero asymmetric cryptography dependencies in the core libraries:

- Default `crypto_profile_status` is `"not-selected"`, which refuses
  `bindings.session_key == "present"` requests with
  `request-session-key-unsupported`.
- When you enable a proof suite, your application supplies a synchronous
  signature verifier callback and (for multi-process or durable deployments) a
  custom replay store. `InMemoryReplayStore` is single-process only.
- Observation-only host and process identifiers are **not secrets, not
  authentication, and not proof of recency**.

See [Getting Started with Identity Evidence](identity-evidence-getting-started.md)
and [ADR-0020](../decisions/ADR-0020-host-and-process-identifier-evidence.md).

## Platform Packaging Coverage

All 7 supported platforms (Linux glibc/musl x64 & arm64, macOS arm64, Windows
x64 & arm64) are covered across CLI, Go (`CGO_ENABLED=0` source), Python
(`cp310-abi3` wheels), and TypeScript (npm platform packages).

- **macOS x64 (Intel)** is officially unsupported. A legacy CLI archive and
  PyPI wheel (`macosx_11_0_x86_64`) remain published for backward compatibility;
  no npm platform package is published for `darwin-x64`.
- **Python `v0.7.2` additions**: prebuilt `musllinux_1_2` (`x86_64`, `aarch64`)
  and `win_arm64` wheels (8 published wheel tags total, plus sdist).
- **TypeScript `v0.7.2` additions**: lazy native addon loading (importing
  `@3leaps/sysprims` never fails on unsupported hosts) and standalone
  `bun build --compile` support without `node_modules`.

## Conformance Baseline

All shared conformance corpora execute across Rust, pure Go, Python, and
TypeScript (see [Cross-Language Conformance](../standards/cross-language-conformance.md)):

- `proc` (`vectors.json` + `host-load-v1.json`), `signal`, `signal-manager`
  (36 reducer vectors), `session`, `timeout`
- `process-catalog/v0`
- `recurrence/v0` (embedded TZDB `2026e`, 446 zones)
- `identity-evidence/v0` (194 vectors) and `identity-evidence-request/v0` (62
  admission vectors, derivation vectors, and 3 examples)

## Upgrading to `v0.7.3`

- **TypeScript & Python `SignalManager.on()`**: now rejects unsubscribed signal
  IDs with `not_subscribed` (and platform-unsupported signals with
  `unsupported_signal`), matching Rust and pure Go. Ensure any signal registered
  via `on()` is included in policy `subscriptions`.
- **TypeScript & Python `SignalManager` shutdown ordering**: when no
  `onShutdown` / `on_shutdown` hooks are registered, `wait()` now waits for
  `on("int")` / `on("term")` delivery callbacks to finish before stopping.
- **Go Windows `timeout` callers (from `v0.7.2`)**: expect fail-closed Job
  errors, `.exe`-only bare program lookup on effective `PATH`, and no implicit
  `SYSTEMROOT` under `EnvClear`. Check `err != nil` before treating
  `TimeoutResult` as wire JSON.
- **Unix `sysprims-timeout` callers (from `v0.7.2`)**: clean initial-signal
  exits during grace report `escalated: false`, and `--preserve-status` returns
  the initial signal's exit code (for example `143` for `SIGTERM`).

See [docs/releases/v0.7.3.md](../releases/v0.7.3.md) and
[docs/releases/v0.7.2.md](../releases/v0.7.2.md) for the complete upgrade
checklists and verification records.
