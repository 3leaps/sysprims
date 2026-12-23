# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Note:** This file maintains the latest 10 releases in reverse chronological order.
> Older releases are archived in `docs/releases/`.

## [Unreleased]

## [0.7.3] - 2026-12-23

### Added

- Cross-platform host load, memory, pressure, and Linux cgroup v2 snapshot
  (`host-load-snapshot/v1`):
  - Schema `schemas/process/v1.0.0/host-load-snapshot.schema.json`
    (`HOST_LOAD_SNAPSHOT_V1` in `sysprims-core`) and 46-vector conformance
    corpus `testdata/conformance/proc/host-load-v1.json`.
  - Read-only collectors and fail-closed JSON wire parsers across Rust
    (`sysprims_proc::host_load`, `parse_host_load_snapshot_json`, plus
    `examples/host_load_admission.rs`), pure Go (`proc.HostLoad`,
    `proc.ParseHostLoadSnapshotJSON` with `CGO_ENABLED=0`), Python
    (`sysprims.host_load`, `sysprims.parse_host_load_snapshot`), TypeScript
    (`hostLoad`, `parseHostLoadSnapshot`), and CLI (`sysprims host-load [--json]`).
- TypeScript `SignalManager`: `[Symbol.dispose](): void` method for `using`
  resource management, matching `ProcessHandle`.

### Changed

- TypeScript and Python `SignalManager.on`: validate that `signalId` /
  `signal_id` is present in policy `subscriptions` (`not_subscribed`) and
  supported on the host OS (`unsupported_signal`), matching Rust
  `SignalManager::handle` and Go `Manager.Handle`.
- CI and release tooling: widen `.github/workflows/typescript-bindings.yml` PR
  path filters (`sysprims-{catalog,evidence,recurrence}` and
  `testdata/conformance/{catalog,signal-manager}`), update `Makefile`
  `GONEAT_VERSION` to `v0.6.12` and `goneat-tools-runner-glibc` to `v0.5.20`,
  report all set legacy `RELEASE_{TAG,RUN_ID,RUN_ATTEMPT}` variables together
  in `scripts/release-fetch-ci-artifacts.sh`, and clarify `RELEASE_CHECKLIST.md`.

### Fixed

- Linux `/proc` exit-race handling (`sysprims-timeout`, pure-Go `timeout`,
  `sysprims-proc`, pure-Go `proc`): skip vanished tasks returning `ESRCH` and
  normalize released `/proc/<pid>/stat` records with `pgrp == -1` and
  `session == -1` to dead state `'X'` during group completion snapshots; handle
  `ESRCH` and non-vanished directory iterator errors in `/proc/<pid>/fd` scans.
- Rust Unix containment acquisition (`sysprims-timeout`): preserve kernel
  `start_time_unix_ms` for owned unreaped child zombies (`SZOMB` on macOS,
  `Z`/`X`/`x` on Linux) after `waitid(WNOWAIT)` ownership verification,
  matching pure-Go `timeout`.
- TypeScript and Python `SignalManager`: chain `shutdown_complete` emission
  behind pending `deliver` callbacks even when no `onShutdown` / `on_shutdown`
  hooks are registered, preventing `wait()` from resolving before async/slow
  `on("term")` or `on("int")` handlers complete; synchronize `SIGTERM` trap
  readiness in `crates/sysprims-timeout` active-close unit test.

## [0.7.2] - 2026-12-22

> **Note:** `v0.7.1` was tagged on 2026-12-21; its Go modules are available from
> the Go module proxy, while crates.io, npm, PyPI, and GitHub Releases were not
> published. `v0.7.2` supersedes `v0.7.1` and includes all `v0.7.1` features plus
> the additions and fixes below.

### Added

- Pure-Go `timeout`:
  - `EnvClear bool` on `TimeoutConfig` and `SpawnContainedConfig` (`json:"-"` on
    `SpawnContainedConfig`) for explicit child environments without parent
    inheritance, plus validation of `Env` keys/values and `Cwd` against NUL
    bytes, empty keys, and `=`.
  - Go-only (`json:"-"`) `ChildState` (`not_started`, `started`,
    `indeterminate`), `Identity`, and `Completion` fields on `TimeoutResult`,
    preserving startup state and containment completion observations across
    normal exits, nonzero exits, timeouts, and post-spawn errors on Unix and
    Windows.
  - Caller-owned `TimeoutConfig.UnixLaunch chan<- UnixLaunchInfo` (`json:"-"`)
    for one-shot, nonblocking post-spawn Unix `GroupByDefault` launch
    observation (`Identity`, `PGID`, `SessionID`) after containment, output
    collectors, and timeout accounting start (fails closed before spawn on
    `Foreground`, Windows, or unbuffered/non-empty channels).
  - Shared Windows suspended-Job spawn path (`CREATE_SUSPENDED`, non-breakaway
    `KILL_ON_JOB_CLOSE` Job, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` explicit stdio,
    `AssignProcessToJobObject`, `IsProcessInJob`, `ResumeThread` verification)
    and single-owner finite-wait loop (`windows_loop.go`) for
    `RunWithTimeoutContext(GroupByDefault)` with `ReliabilityGuaranteed`.

### Changed

- Pure-Go `timeout` on Windows (`GroupByDefault`): fails closed before user
  code executes if Job creation, assignment, or `IsProcessInJob` fails (instead
  of degrading to `best_effort`), resolves bare names as `.exe` against
  explicit effective `PATH`, and passes the exact caller environment under
  `EnvClear` without implicit `SYSTEMROOT` injection. `Grouping: Foreground`
  retains `os/exec` opt-out behavior. Amended
  `docs/decisions/ADR-0003-group-by-default.md` with the per-language
  fail-closed matrix (Rust `run_with_timeout` on Windows remains `best_effort`
  for now).
- Pure-Go `timeout` on Windows: `mergeEnv` now folds variable names
  case-insensitively while preserving per-drive (`=C:=...`) entries and
  deterministic sorted override resolution.

### Fixed

- Pure-Go `timeout` on Unix: preserve `ContainmentIdentity.StartTimeUnixMS` for
  fast-exiting `GroupByDefault` children that are already unreaped zombies
  (`Z`/`X`/`x` on Linux, `SZOMB` on macOS) after `waitid(WNOWAIT)` ownership
  verification, while regular identity and liveness probes keep treating zombies
  as absent.
- Pure-Go `timeout` on Windows: handle `TerminateJobObject` errors by closing
  the `KILL_ON_JOB_CLOSE` Job handle before waiting on child exit, bound
  cleanup waits, preserve high-bit Windows DWORD exit codes without `int32`
  sign-extension, and report `unknown` completion when termination fails or
  cleanup wait expires.
- Python and TypeScript live-evidence tests: guard `collect_process_identifier`
  assertions when Linux `/proc/sys` is over-mounted even when `/etc/machine-id`
  establishes a composite host identifier (fixes `manylinux2014_x86_64` release
  wheel verification).

## 0.7.1 - 2026-12-21 (tagged for Go; not published to crates.io, npm, or PyPI; superseded by v0.7.2)

### Added

- `identity-evidence-request/v0` across Rust (`sysprims-evidence`), pure Go
  (`evidence`, `CGO_ENABLED=0`), Python (`PyO3`), and TypeScript (`N-API`,
  Node and Bun): envelope builder, wire and value admission, request and
  public-key digest derivation, possession-proof transcript construction,
  `InMemoryReplayStore`, and custom replay store and signature verifier
  callbacks.
- Python and TypeScript bindings for `identity-evidence/v0` (`admit_report_bytes`,
  `admit_and_validate_report`, `compare_host_identifiers`,
  `compare_native_observations` and TypeScript camelCase equivalents) and live
  OS `procobserve` collectors (`collect_host_identifier`,
  `collect_process_identifier`, `observe_process`, `build_observation_report`).
- Full 4-way conformance coverage across all 62 `identity-evidence-request/v0`
  admission vectors, derivations, examples, and 194 `identity-evidence/v0`
  wire, example, report shape/semantic/DAG, host comparison, and native
  observation comparison vectors, plus a 443-line Rust/Go NDJSON crosscheck in
  CI.
- Pure-Go `proc` parity with `v0.7.0`: `ControllingTTY`
  (`ProcessOptions.IncludeControllingTTY`), `ProcessCWD`,
  `HostMemoryPressure`, `ProcessOptions.OmitCmdline`, and `ChildPIDs`.
- Python and TypeScript `SignalManager`, `SignalManagerReducer`,
  `SignalManagerPolicy`, and `SignalManagerError` backed by
  `sysprims_signal::manager`, verified against all 36 shared
  `reducer.vectors.json` conformance vectors.
- TypeScript async `runWithTimeout` and RFC 5545 `RecurrenceRule`
  (`contract: recurrence/v0`) bindings with `tzdbVersion`,
  `recurrenceContract`, and `recurrenceCorpusDigest`.
- Prebuilt `musllinux_1_2` (`x86_64`, `aarch64`) and `win_arm64` Python
  `cp310-abi3` wheels, lazy TypeScript native addon loading with
  `bun build --compile` standalone binary support, and updated support matrix
  documentation.

### Fixed

- `sysprims-timeout` (Unix): exit the post-signal grace period early once the
  containment process group is confirmed empty (including Linux zombie-reaped
  leaders), avoid spurious `kill_after` sleeps, and report
  `TimeoutOutcome::TimedOut.escalated` accurately.

### Changed

- Removed expired dependency cooling exceptions for `serde`, `serde_core`, and
  `serde_derive` `1.0.230` following expiration of the 7-day cooling window.

## [0.7.0] - 2026-12-15

### Added

- `sysprims-proc` (Rust-first):
  - `ControllingTty` (`#[non_exhaustive]`) on `ProcessInfo.controlling_tty`
    (opt-in via `ProcessOptions::with_controlling_tty()`, preserving strict
    `process-info.schema.json` compatibility on default snapshots) and
    `controlling_tty(pid)` (macOS `e_tdev` + `devname_r`, Linux `/proc/[pid]/stat`
    `tty_nr`, Windows `ControllingTty::Unsupported`).
  - `process_cwd(pid)` for targeted per-PID working directory inspection with
    unlinked-directory detection (`macOS` `PROC_PIDVNODEPATHINFO`, `Linux`
    `/proc/[pid]/cwd`, `Windows` self-PID via `GetCurrentDirectoryW` and
    `NotSupported` for external PIDs).
  - `host_memory_pressure()` and `HostMemoryPressureLevel` (`#[non_exhaustive]`;
    macOS `kern.memorystatus_vm_pressure_level`, `NotSupported` on Linux/Windows).
  - `ProcessOptions::without_cmdline()` (`omit_cmdline: bool`, wire-compatible
    default-false) for metadata-only process enumeration with zero argv kernel
    reads; rejects `include_env && omit_cmdline` on all platforms.
  - `child_pids(ppid)` for direct, sorted, deduplicated child PID enumeration.
- `sysprims-core`: `SysprimsError::ResourceUnavailable` (error code `9`),
  mapped consistently across Rust, Go (`syserror.ErrResourceUnavailable`),
  Python (`SysprimsErrorCode.RESOURCE_UNAVAILABLE`), TypeScript
  (`SysprimsErrorCode.ResourceUnavailable`), and `docs/decisions/ADR-0008-error-handling.md`
  without renumbering existing codes `0..=8` and `99`.
- `sysprims-timeout`: `ContainmentAdoptionError::os_error()` accessor derived
  from the preserved failure cause without adding a struct field.

### Changed

- **Source-breaking (`0.x` minor):** `SysprimsError` adds the
  `ResourceUnavailable` variant (exhaustive `match` arms must handle it), and
  `ProcessInfo` and `ProcessOptions` are now `#[non_exhaustive]` (construct via
  `Default::default()` / builder methods instead of exhaustive struct literals).
  When `ProcessOptions::without_cmdline()` is enabled, `ProcessInfo.name` comes
  from the kernel short name (`comm`) or executable basename rather than `argv[0]`.

## [0.6.1] - 2026-12-14

### Fixed

- The release workflow's package check packages the first crate in the
  crates.io publication order (`sysprims-catalog`) instead of
  `sysprims-core`, which cannot be packaged before `sysprims-catalog` of the
  same version is on crates.io, and the same check now runs on pull requests.
- `scripts/release-integrity.mjs` retries `gh release download` in `uploaded()`
  on transient `"release not found"` responses right after draft creation.
- `scripts/signal-crosscheck.sh` checks TypeScript `dist-test` freshness and
  surfaces `node --test` failure output instead of hiding it.

### Security

- Updated `serde`, `serde_core`, and `serde_derive` from yanked `1.0.229` to
  `1.0.230` in `Cargo.lock` and `bindings/python/Cargo.lock`, and
  `pin-project-lite` from yanked `0.2.18` to `0.2.19` in `Cargo.lock`.
- Removed the expired `serde_json` cooling exception from
  `.goneat/dependencies.yaml`.

## [0.6.0] - 2026-12-09

### Added

- `sysprims-catalog` crate (`no_std`, no dependencies, `forbid(unsafe_code)`)
  and pure-Go `catalog` package carrying the signal and exit-code catalog from
  the 3leaps crucible `process-catalog/v0` contract (`0.1.0`, vendored from
  crucible `v0.2.17` under `testdata/conformance/catalog/process-catalog-v0`
  with a pinned manifest digest and per-artifact hash checks). Tables are
  generated by `scripts/gen-process-catalog.py`, which validates the export
  fail-closed and refuses every crucible reject mutation. Both pass all 36
  crucible conformance vectors and a field-by-field parity check against the
  export. API: signal resolution by name, id, alias, or per-platform number;
  glob matching; Windows mapping; exit-code lookup; BSD sysexits mappings in
  both directions; profile comparison; lossy shell `128+N` projection; and
  observed-exit interpretation.
- Python and TypeScript catalog lookups: `catalog_source` / `catalogSource`,
  `list_catalog_signals` / `listCatalogSignals`, `resolve_signal` /
  `resolveSignal`, `resolve_signal_number` / `resolveSignalNumber`,
  `exit_code_info` / `exitCodeInfo`, `map_bsd_to_fulmen` / `mapBsdToFulmen`,
  `map_fulmen_to_bsd` / `mapFulmenToBsd`, `compare_profile_code` /
  `compareProfileCode`, `shell_presentation` / `shellPresentation`,
  `shell_signal_exit_code` / `shellSignalExitCode`, and
  `interpret_observed_exit` / `interpretObservedExit`. Lookup failures raise
  `CatalogError` carrying the contract error code. Both bindings run the 36
  crucible vectors.
- `make catalog-pin-check` (part of `make check`) and
  `make catalog-sync CRUCIBLE_REF=<tag>`.
- Signal manager in `sysprims_signal::manager` (Rust) and the Go `signal`
  package, specified by
  `docs/design/sysprims-signal/signal-manager-contract.md`. It has a pure
  policy reducer (`Policy`, `State`, `reduce`; Go `ManagerPolicy`,
  `ManagerState`, `Reduce`) with explicit subscriptions (default `int` and
  `term`), an optional double-tap force exit (default window and exit code from
  the catalog), and an optional shutdown grace deadline. Rust and Go pass the
  same reducer vectors in `testdata/conformance/signal-manager`.
  - The runtime is `SignalManager` (Go `Manager`): handlers per signal,
    shutdown hooks, diagnostics, and an opt-in exit adapter. The core never
    exits the process. Only one manager can be active per process. Stop is
    sticky, restores the previous signal dispositions, and removes the console
    handler.
  - The Rust Unix backend uses `sigaction` and a self-pipe. Signals that are
    ignored at start are left ignored, and a handler installed by someone else
    is refused. The Rust Windows backend uses `SetConsoleCtrlHandler`. The Go
    runtime uses `os/signal`.
  - The signal manager is ported from rsfulmen v0.3.1 and relicensed to MIT OR
    Apache-2.0 (see `NOTICE`).

### Changed

- **Breaking:** signal and exit-code data now come from `sysprims-catalog`
  instead of `rsfulmen`.
  - `sysprims_core::signals` is removed. Use `sysprims_signal` (native
    constants, lookups) or `sysprims_core::catalog` / `sysprims_catalog`.
    `sysprims_core::exit_codes` keeps every `EXIT_*` constant name and value,
    now generated from the catalog. Its rsfulmen helpers are removed:
    `ExitCategory` (with `name`, `from_code`), `ExitCode`, `lookup_exit_code`,
    `get_exit_name`, `list_by_category`, `list_exit_codes`, `is_success`,
    `is_signal_exit`, and `get_signal_from_exit`. Catalog equivalents:
    `catalog::exit_code`, `catalog::exit_code_by_name`,
    `catalog::exit_categories`, `catalog::exit_code_table`, and
    `catalog::interpret_observed_exit` (an exit code in `129..=255` is a
    shell-presentation candidate, not proof of signal termination).
  - `sysprims_signal` no longer glob re-exports `rsfulmen::foundry::signals`.
    It exports the nine native constants (`SIGHUP`, `SIGINT`, `SIGQUIT`,
    `SIGKILL`, `SIGUSR1`, `SIGUSR2`, `SIGPIPE`, `SIGALRM`, `SIGTERM`), the
    catalog `Signal` type, `catalog`, and `list_signals`, `lookup_signal`,
    `lookup_signal_by_id`, `get_signal_number`, `resolve_signal_name`, and
    `match_signal_names`. Removed with the glob: `SignalBehavior`,
    `FallbackBehavior`, `SupportLevel`, `WindowsSupportLevel`,
    `WindowsFallback`, `PlatformOverrides`, `BehaviorPhase`, `Behavior`,
    `PlatformSupport`, the `EXIT_SIG*` constants, `lookup_signal_by_number`,
    `signal_count`, `resolve_signal`, `list_signal_names`, `lookup_behavior`,
    `list_behaviors`, `get_platform_support`, `is_signal_supported`,
    `list_platform_support`, `get_exit_code`, `get_exit_code_for_platform`,
    `signal_from_exit_code`, and `get_signal_number_for_platform`. Catalog
    equivalents: `catalog::resolve_signal_number`, `catalog::signals().len()`,
    `catalog::resolve_signal_name`, `Signal::platform_support`,
    `catalog::shell_signal_exit_code`, `catalog::interpret_observed_exit`,
    `Signal::number(platform)`, and `catalog::exit_codes::EXIT_SIGNAL_*`.
    The rsfulmen behavior tables (`lookup_behavior`, `list_behaviors`) have
    no catalog equivalent.
  - `Signal` is a static catalog record (`&'static str` fields, typed
    capabilities and Windows mapping) rather than the rsfulmen struct.
  - Signal listing and glob matching return signals in catalog id order
    (`alrm`, `hup`, `int`, `kill`, `pipe`, `quit`, `term`, `usr1`, `usr2`) in
    Rust, Go, Python, and TypeScript. This changes the name order in the
    "matched multiple signals" error and in `testdata/conformance/signal`
    `match-star-all`.
  - Name resolution trims ASCII whitespace and folds ASCII case only, in Rust
    and Go (Go previously used Unicode `strings.ToUpper` / `TrimSpace`).
  - `sysprims-signal` and the Go `signal` package check every native constant
    against the target ABI at compile time (`libc` / `syscall`). Unix targets
    the catalog does not cover (for example `linux/mips`, NetBSD, OpenBSD,
    Solaris) now fail to compile instead of using Linux numbers.
- **Breaking:** the guard-loop signal controller moves from
  `sysprims_core::guard_signals` to `sysprims_signal::guard` and runs on the
  new signal manager. There is no compatibility shim.
  - `GuardSignals` and `StopFlagHandle` move unchanged in name.
    `GuardSignals::manager()` returns `sysprims_signal::manager::SignalManager`.
    The rsfulmen re-exports `SignalManager`, `DoubleTapConfig` and
    `SignalManagerError` are removed.
  - New: `GuardSignals::stop_handle()` returns a `GuardStopRequest`
    (`Clone + Send + Sync`) that stops the guard from another thread.
  - Only one `GuardSignals` (or `sysprims_proc::GuardRunner`) can be active per
    process. A second one fails to start until the first is dropped.
  - A second Ctrl+C within 2 s still exits with 130, through the manager's
    process exit adapter. When the guard finishes, the previous signal
    dispositions are restored, so a Ctrl+C after `request_stop` takes the
    default action.
  - `GuardRunner::signals()` returns `&sysprims_signal::guard::GuardSignals`.
    `GuardRunner::new` rejects a zero tick interval before registering signal
    handlers.
- sysprims no longer depends on `rsfulmen`. Its transitive dependencies
  `signal-hook`, `signal-hook-registry`, `ctrlc` and `nix` 0.32 leave the
  tree with it.
- `sysprims kill --list` prints the signal table ordered by signal number.
- Go `signal` package delegates lookups to the new `catalog` package and
  defines its `SIG*` constants per OS from the catalog tables.
- Development tooling pins goneat v0.6.11 and the fulmen-toolbox v0.5.19
  runner image. `make bootstrap` installs shfmt 3.15.0, the version in that
  image, and the tool check fails on an older shfmt on `PATH`.

### Fixed

- `SIGUSR1` / `SIGUSR2` on FreeBSD now use the FreeBSD numbers (30 / 31) in
  Rust and Go. They previously used the Linux values (10 / 12). The signal
  conformance vectors carry a `freebsd` entry and both difftools select it.
- `make release-find-run` suggests `make release-clean` first when
  `dist/release` already holds a staged release.
- TypeScript: `resolveSignalName`, `matchSignalNames`, `killByName`,
  `killGroupByName`, and the expected start identity of `openProcessHandle`
  replace a lone UTF-16 surrogate with U+FFFD before calling the native module.
  Under Bun, such input previously lost the surrogate, so `"TERM\ud800"`
  resolved to `TERM`.

### Security

- `serde_json` is updated to 1.0.157, which fixes RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650.

## [0.5.3] - 2026-12-02

### Added

- Creation-owned contained spawn (`sysprims_timeout::spawn_contained_spec`,
  `ContainedSpawnSpec`, `ContainedStdio`, `ContainedChild`,
  `ContainedSpawnError`) across Unix and Windows, with `CREATE_SUSPENDED`
  non-breakaway `KILL_ON_JOB_CLOSE` Job Object assignment, `IsProcessInJob`
  verification, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, explicit `PATH`-only
  lookup, `GetSystemDirectoryW` `cmd.exe` resolution, CVE-2024-24576 `.bat`/`.cmd`
  escaping, and Unicode case-folding environment blocks.
- Pure-Go Windows creation-owned `timeout.SpawnContained` (`CGO_ENABLED=0`)
  with pinned Job Object buffers (`runtime.Pinner`), canonical merged `PATH`
  precedence, and bounded suspended-child cleanup.
- Pure-Go `proc.MemoryFootprintBytes(pid)` across macOS (`proc_pid_rusage`
  `RUSAGE_INFO_V2` `ri_phys_footprint`), Linux (raw-byte `/proc/[pid]/status`
  `RssAnon + VmSwap`), and Windows (`GetProcessMemoryInfo`
  `PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`), matching Rust
  `sysprims_proc::memory_footprint_bytes`.
- `docs/standards/cross-language-conformance.md` documenting shared conformance
  vectors and RFC 8785 (JCS) NDJSON differential testing across Rust, pure Go,
  TypeScript, and Python.
- Release ceremony helpers (`make release-find-run`,
  `make release-publish-registries`, `make release-registry-status`) and
  fail-fast `SYSPRIMS_CARGO_TOKEN_FILE` validation.

### Changed

- Unified Rust `sysprims_timeout::managed::spawn` on `ContainedChild` +
  `spawn_contained_spec` across Unix and Windows, enabling Windows `guaranteed`
  / `kernel_enforced_job` managed containment across Rust, Go, Python, and
  TypeScript, and updated `testdata/conformance/timeout/vectors.json` and all
  four conformance runners (including `env-key-with-equals`).
- Batched npm native package uploads with a shared visibility poll in
  `scripts/npm-release.mjs`.

### Fixed

- Aligned Windows `ERROR_ACCESS_DENIED` spawn mapping to
  `PermissionDeniedCommand` in Rust `sysprims-timeout`.
- Stabilized `adopted_guard_completes_after_leader_exit` in privileged timeout
  tests and moved the Unix-only grace-period wait Go test into
  `timeout/timeout_unix_test.go`.

## [0.5.2] - 2026-12-01

### Added

- Host and process identifier evidence profiles (`host-identifier:v0`,
  `host-declaration:v0`, `process-identifier:v0`, `process-declaration:v0`)
  across Rust (`sysprims-evidence`) and pure Go (`evidence`, `CGO_ENABLED=0`),
  aligned with the vendored `3leaps/crucible` `v0.2.16` `identity-evidence/v0`
  corpus and `ADR-0020`:
  - Typed source validation, composite and process-incarnation derivation,
    RFC 9562 `to_uuid_v8` / `ToUUIDv8` display projection, explicit
    policy-driven host comparison, declaration separation, strict canonical JSON
    admission (`canonprims`), observation-only report envelopes, and
    report-bundle admission.
- Live OS host-identifier and process-identifier collectors across Rust
  (`sysprims-proc::observation::{collect_host_identifier, collect_process_identifier}`)
  and pure Go (`procobserve.{CollectHostIdentifier, CollectProcessIdentifier}`,
  `CGO_ENABLED=0`) on Linux (`/etc/machine-id`, `/proc/sys/kernel/random/boot_id`,
  opt-in descriptor-anchored `--probe-dmi`, `timens`-scoped process start
  identity) and macOS (`/usr/sbin/ioreg` with minimal `LC_ALL=C` environment and
  bounded stdout, `kern.bootsessionuuid`, `kinfo_proc` start identity), with
  explicit `unsupported` outcomes on Windows.
- `sysprims host-id` and `sysprims process-id` (`--pid <PID> | --parent`) CLI
  subcommands supporting `--format report|payload|uuid-v8`, `--namespace`,
  `--host-namespace`, `--probe-dmi`, and `--observed-at`.
- `sysprims_proc::memory_footprint_bytes(pid)` querying each platform's native
  non-RSS memory footprint metric: macOS `proc_pid_rusage(RUSAGE_INFO_V2)`
  `ri_phys_footprint`, Linux raw-byte `/proc/[pid]/status` `RssAnon + VmSwap`,
  and Windows `GetProcessMemoryInfo` `PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`.
- Cross-language live Rust vs pure-Go host-identifier and process-identifier
  canonical JSON parity checks in `scripts/evidence-crosscheck.sh`, and
  `procobserve/host.go` `HostCollectorVersion` sync/drift checks in
  `scripts/version-pack.mjs`.

### Changed

- Updated `napi` to `3.16.3`, `napi-derive` to `3.7.2`, paired Rust/Go
  `canonprims` to `0.1.5`, and `golang.org/x/sys` to `v0.50.0`.
- Default `sysprims` CLI `--log-level` is now `warn` (suppressing `INFO`
  diagnostics on stderr unless `--log-level info` or `debug` is passed).

### Fixed

- Hardened release ceremony tooling (`scripts/release-index-entry.py`
  `--distinguish-transient`, `scripts/release-crates-dry-run.sh`,
  `scripts/npm-release.mjs` CDN visibility window, and `RELEASE_CHECKLIST.md`).

## [0.5.1] - 2026-11-20

### Fixed

- `registry-publish.yml` installs `decernor` from the committed pin
  `config/release/decernor-ci-sha256.txt` and installs the pinned `yamlprims`
  CLI, so PyPI and npm publication can verify the published release. PyPI and
  npm go from `0.4.0` to `0.5.1`; `0.5.0` was not published to either.

### Changed

- `rsfulmen` `0.1.7` loads its embedded foundry catalogs with `yamlprims`
  instead of `serde_yaml_ng`. `unsafe-libyaml` (RUSTSEC-2024-0449) is no
  longer in the dependency tree, and `deny.toml` no longer ignores that
  advisory.
- `sysprims-timeout` no longer declares an unused `rsfulmen` dependency.
- `scripts/ci-install-decernor.sh` installs decernor for CI and registry
  publication from the committed pin.
- Workflow run steps carry no `${{ }}` expressions; values reach the shell
  only through `env:`. A run line that plainly reaches the network, installs
  a tool, carries a 64-hex digest, or calls a release-tool installer must
  appear exactly in the committed `config/ci/reviewed-run-lines.txt`;
  `make ci-pins-check` refuses anything else. Release tools are installed only
  by `scripts/ci-install-<tool>.sh` from committed pin files, which CI runs on
  every pull request. CI pins `cargo-audit` `0.23.0`, `govulncheck` `v1.9.0`,
  and `gosec` `v2.29.0`.
- `make release-download` reads `SYSPRIMS_RELEASE_RUN_ID` and
  `SYSPRIMS_RELEASE_RUN_ATTEMPT`; the unprefixed names are refused.
- New `make release-stage` (release notes, anchors, payload check, checksums);
  release guard failures name the make target(s) to run next.
- A `yamlprims` digest mismatch names the pinned release and a versioned
  install path; `verify-signatures.sh` prints its usage when
  `SYSPRIMS_RELEASE_TAG` is unset.

## [0.5.0] - 2026-11-16

### Added

- Pure-Go `syserror` and `signal` packages (`github.com/3leaps/sysprims/syserror`,
  `github.com/3leaps/sysprims/signal`, `CGO_ENABLED=0`): structured errors,
  the signal catalog, PID/PGID validation, and signal and group dispatch.
- `ProcessHandle` and `SignalBinding` across Rust (`sysprims-signal`, re-exported
  from `sysprims-proc`), Go, Python, and TypeScript: OS-verified process handles
  backed by `pidfd_open`/`pidfd_send_signal` on Linux (with an `ENOSYS` fallback
  for kernels older than 5.3), `kqueue` `EVFILT_PROC` with `KERN_PROC_PID`
  start-time verification on macOS, and `OpenProcess`/`GetProcessTimes` on
  Windows.
- Pure-Go `session` package (`github.com/3leaps/sysprims/session`): POSIX
  session and process-group management (`RunSetsid`, `SpawnDetached`,
  `RunNohup`, `SpawnInGroup`, `SpawnWithSessionReceipt`, and the
  `Getpgid`/`Getsid`/`Setpgid`/`Setsid` primitives).
- Pure-Go `timeout` package (`github.com/3leaps/sysprims/timeout`):
  `RunWithTimeout`, `RunWithTimeoutContext`, `TerminateTree`, and
  `SpawnContained`/`ContainedProcess` with containment completion receipts
  (process groups on Unix, Job Objects on Windows).
- Pure-Go `proc` package (`github.com/3leaps/sysprims/proc`): process snapshots
  and filtering, `GetProcess`, `WaitPID`, ancestor and descendant traversal,
  `KillDescendants`, guard steps, `ListFds`, `ListeningPorts`, and
  `ProcessByPort` on Linux, macOS, and Windows.
- Shared conformance vectors for `signal`, `session`, `timeout`, and `proc`
  under `testdata/conformance/`: Go and Python RFC 8785 (JCS) NDJSON output is
  diffed against Rust, and the TypeScript tests verify the same vectors.
- `registry-publish.yml`: PyPI and npm Trusted Publishing (OIDC) directly from
  the signed, immutable GitHub Release, without rebuilding artifacts.

### Changed

- All Go packages now live in the root module `github.com/3leaps/sysprims`
  (`go 1.26.0`) and build with `CGO_ENABLED=0`; `go/recurrence` remains a
  separate module.
- npm CDN readiness polling during publication now waits up to 180 seconds.
- The workflow digest, permission and CI-pin checkers use only the Python
  standard library: they read YAML with the yamlprims CLI
  (`SYSPRIMS_YAMLPRIMS_BIN`), run only if its SHA-256 matches a digest pinned
  in `config/yamlprims-cli.txt`. PyYAML is no longer required.

### Removed

- The cgo Go bindings module `github.com/3leaps/sysprims/bindings/go/sysprims`
  and its prebuilt native libraries. Use the root module packages instead.
  Existing `bindings/go/sysprims/v0.4.0` and earlier tags remain resolvable.
- The C-ABI crate `sysprims-ffi` (never published to crates.io), its generated
  header, and `cbindgen.toml`. Release plans from 0.5.0 onward no longer carry
  an `ffi` surface.

## [0.4.0] - 2026-11-08

### Added

- `sysprims-evidence` crate and pure-Go `evidence` package
  (`github.com/3leaps/sysprims/evidence`): `contract: identity-evidence/v0` wire
  admission, report construction, `local-process-session:v0`, and
  `native-process-observation:v0` derivation with RFC 8785 canonical JSON (JCS),
  SHA-256 digests, and cross-language conformance parity.
- `sysprims-proc::observation` module and pure-Go `procobserve` package
  (`github.com/3leaps/sysprims/procobserve`): native process snapshots,
  executable hashing, 64-bit Darwin `KERN_PROCARGS2` and Linux `/proc/<pid>`
  `openat2` (`RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS`) collectors, and
  `ProcessContinuityHandle` (`pidfd` on Linux, `kqueue` `EVFILT_PROC` on macOS)
  for exit waiting and identity re-verification.
- Python `cp310-abi3` bindings (`bindings/python`, PyPI `sysprims`): PyO3 and
  maturin extension covering process inspection, signals, session and group
  spawn, contained spawn (`spawn_contained`), timeout execution, and
  `recurrence/v0` evaluation, with typed `.pyi` stubs (`py.typed`), offline
  source-distribution checks, multi-platform wheels, signed GitHub Release
  inventory integration, and PyPI PEP 740 attestation verification.
- Centralized CI runner-label and Rust toolchain pin registry
  (`config/ci/pins.toml`, `scripts/ci-pins.py`), composite
  `.github/actions/setup-rust`, and `scripts/release-index-entry.py` for
  `crates.io` sparse-index checksum queries.

### Changed

- Cargo publication dry-run (`scripts/release-crates-dry-run.sh`) and registry
  integrity checks (`scripts/release-integrity.mjs`) query `index.crates.io`
  directly via `scripts/release-index-entry.py` instead of the cached
  `crates.io` REST API.
- TypeScript release packaging stages verified `.tgz` archives with tar-header
  and manifest validation during `release-stage-published`.
- CI adds cross-platform Linux, macOS, and Windows jobs for `evidence` and
  `python-bindings` (including Windows `NOT_SUPPORTED` Python test parity) and
  normalizes `windows-arm64` Go version-probe line endings.

### Fixed

- Linux `/proc/net/{tcp,tcp6,udp,udp6}` local port hex parsing in
  `sysprims-proc` (`listening_ports` previously byte-swapped port numbers
  already formatted in host byte order by the kernel).
- Standalone Go sub-module and container smoke checks in `go-bindings.yml` now
  set `GOWORK=off` and `GOFLAGS=-buildvcs=false` so Go 1.21/1.22 sub-module
  invocations inside a repository checkout do not inherit the root `go.work`
  (`go 1.26.0`) or fail VCS ownership checks across container UID boundaries.

## [0.3.0] - 2026-11-02

### Added

- `sysprims-recurrence` crate: RFC 5545 recurrence rules under
  `contract: recurrence/v0` with canonical JSON (RFC 8785), digest, canonical
  text, and expansion into UTC instants over an embedded tzdb 2026e bundle.
  Passes the recurrence/v0 conformance corpus
  (`sha256:69387023c21ca147f2dd59c4e47f48447f5eb3ad77121975aab0e4fe0680b35b`,
  tzdb `2026e`).
- `go/recurrence`: a pure-Go implementation of the same contract (module
  `github.com/3leaps/sysprims/go/recurrence`, no cgo, standard library only,
  same embedded tzdb bundle) that agrees with the Rust crate on the pinned
  corpus and on generated rules.
- Committed release identity and signed tag ceremony (`docs/security/release-signing-keys.asc`,
  `docs/security/sysprims-minisign.pub`, `keys/expected-fingerprints.*`, and
  `decernor`-verified tag and fingerprint anchor checks).
- Immutable GitHub Release promotion (`make release-publish`), published
  release staging (`make release-stage-published`), and post-publish registry
  and Sigstore SLSA v1.0 provenance verification (`make release-verify-registries`).
- Cargo credential-provider publication gate (`scripts/release-cargo-provider.py`,
  `make release-source-check`, and `make release-crates-publish`) enforcing
  detached tag export, source-tree checks, immutable release verification, and
  per-crate interactive confirmation before releasing a `crates.io` token.
- Timeout CLI installation guide (`docs/guides/timeout-cli.md`) covering macOS,
  Linux, and Windows options alongside embeddable library guidance.

### Changed

- CI release workflows (`release.yml` and `typescript-napi-prebuilds.yml`) run
  with read-only permissions and upload unsigned workflow artifacts; draft
  release creation and dual signing run locally through maintainer targets.
- Bootstrap (`make bootstrap`) installs exact-pinned tools through `goneat`
  from `.goneat/tools.yaml` (upgraded to `goneat` `v0.6.5` and `sfetch`
  `v0.4.11`).
- TypeScript CI workflow adds an always-running `TypeScript Gate` aggregate job
  for branch-protection status checks.
- Documentation (`README.md`, `ADR-0003`, and `timeout-spec.md`) clarifies that
  GNU `timeout` 9.11 and uutils signal the process group by default on Unix and
  positions `sysprims` around Windows Job Objects, typed reliability receipts,
  and MIT/Apache-2.0 embeddable library bindings.

### Fixed

- Corrected the state of organization in the license trailer (North Carolina LLC).
- Split verbatim SPDX `LICENSE-MIT` and `LICENSE-APACHE` texts from `NOTICE` and
  placed matching copies in `bindings/go/sysprims`, `go/recurrence`, and
  `bindings/typescript/sysprims` so `pkg.go.dev`, GitHub `licensee`, and npm
  package scanners resolve the dual-license metadata cleanly.

## [0.2.4] - 2026-09-19

### Added

- Managed contained-process handle for Go and TypeScript. sysprims performs
  the spawn and returns an opaque native-owned capability token. Unix success
  reports `guaranteed` acquisition with `cooperative_group` boundary strength.
  Windows fails before spawn. Completion evidence stays distinct from
  reliability and boundary strength. `RunWithTimeout`, `terminateTree`, and
  `spawnInGroup` are unchanged.
- Machine-readable release surface plans and integrity guards for provenance,
  coordinated tags, generated bindings, downloaded artifacts, checksums,
  signatures, remote draft contents, and publication state.

### Changed

- Development and CI tool pins now use goneat v0.6.0 and the v0.5.6 tools
  runner, with compatible dependency refreshes.
- The locked `smallvec` dependency is updated to 1.16.1.

### Fixed

- Bounded containment waits return while another caller owns cleanup. Native
  finalization retains exclusive guard ownership without holding the slot state
  lock through cleanup. Go containment methods retain their wrapper through
  native calls with `runtime.KeepAlive`.
- Go and TypeScript managed-containment documentation now covers deadlines,
  lifecycle operations, platform boundaries, and explicit disposal.
- Native containment deadlines retry cleanup errors and unconfirmed reap until
  finalization or close. Leaders that exited naturally before deadline cleanup
  report `completed`; deadline enforcement retains `timed_out` across retries.
- Managed containment close recycles a registry slot only after cleanup
  confirms the child is reaped. An `exited: false` outcome stays active and
  retryable instead of becoming inert. Go and TypeScript keep the wrapper
  token until native close succeeds. Termination signals are range-checked
  before spawn. A native deadline monitor is reserved unarmed before spawn
  success and armed infallibly with the token plus absolute deadline after
  insertion, so monitor-setup failure cannot leave an unreachable active
  child and a returned deadline handle is always armed. Failed
  active Close preserves or re-arms that deadline until a terminal transition
  commits. Go `Wait` rejects negative durations and does not treat a positive
  sub-millisecond timeout as infinite.

## [0.2.3] - 2026-09-01

### Added

- Cargo publication metadata for the five Rust library crates:
  `sysprims-core`, `sysprims-signal`, `sysprims-session`, `sysprims-proc`,
  and `sysprims-timeout`.
- Crate-local README files for the Rust library crates so crates.io package
  pages have standalone summaries.
- `make release-check`, which validates version coherence and constructs the
  workspace Cargo packages without publishing.
- Release checklist steps for crates.io publication order and negative
  controls that keep the CLI, C FFI crate, and TypeScript N-API crate
  unpublished as Rust crates.

### Changed

- Workspace-internal Cargo dependency pins now carry the release version
  alongside their local paths, so published library crates resolve correctly.
- Pull-request TypeScript validation installs dev tooling with
  `npm install --omit=optional`, allowing release-prep branches to reference
  same-version platform packages before those packages exist in the npm
  registry.

## [0.2.2] - 2026-08-30

### Added

- A prepared Windows Job receipt for PTY adapters that create one child
  suspended, assign and verify that exact process before first execution, and
  transfer the owned Job into a `ContainmentGuard`.
- Independent `ContainmentBoundaryStrength` evidence. A pre-execution,
  non-breakaway Windows Job reports `kernel_enforced_job`; Unix groups report
  `cooperative_group`; unproven stronger boundaries report `unknown`.

### Changed

- Receipt-bound containment verifies the exact owned child, acquisition
  identity, group or Job membership, and unreaped ownership before acting.
- Release version tooling synchronizes the Rust workspace, TypeScript root and
  lockfile, and all authored npm platform manifests at `0.2.2`; pre-tag guards
  reject incoherent version packs.

### Fixed

- Unix containment accepts only the exact exited-but-unreaped leader transition
  when the child exits during group validation or signaling, while live
  identity changes and lost reap ownership continue to fail closed.
- Parent-side receipt minting waits within a fixed bound for the child hook's
  complete pre-exec acknowledgement instead of failing on a scheduling delay;
  absent, partial, duplicate, or invalid acknowledgements still fail closed.

### Upgrade Notes

- The separately versioned `sysprims-pty` adapter composes the prepared Unix
  session and Windows Job seams with PTY-owned process creation. It is not part
  of the core tag.
- `Guaranteed` remains acquisition and group-signaling evidence.
  `kernel_enforced_job` is a separate boundary-strength value, not a sandbox
  claim.
- Managed owned-containment APIs remain Rust-only; the C FFI, Go, and
  TypeScript public APIs do not gain that lifecycle in this release.

## [0.2.1] - 2026-08-27

### Added

- Safe `spawn_contained(Command)` acquisition for owned Unix children. The
  child enters a new session and process group in its pre-exec hook, and the
  returned guard retains the same-spawn proof needed for group signaling.
- A receipt-bound PTY adapter seam: `prepare_session_acquisition` provides the
  replacement `setsid` hook and pending proof, while the generic
  `contain_acquired_session` constructor is explicitly `unsafe`.
- Fixed-size, async-signal-safe child acknowledgement and one-shot acquisition
  tokens that fail closed on missing, partial, duplicated, or mismatched use.
- Privileged disposable-container coverage for hostile descendants that leave
  their acquired Unix process group.

### Changed

- `TreeKillReliability::Guaranteed` now requires race-free spawn-time
  acquisition plus retained group-signaling eligibility. It does not claim
  that descendants cannot later leave a cooperative Unix process group.
- Receipt-bound termination revalidates the child, session, process group, and
  exclusive unreaped ownership before signaling. The leader remains unreaped
  through final group escalation so its PID and PGID cannot be reused.
- PID-only and legacy group-spawn paths remain `best_effort`; post-spawn owned
  adoption remains `unproven`.
- Guaranteed Windows spawn continues to fail closed until create-suspended Job
  assignment is available.

### Fixed

- A leader-exit race between live identity validation and process-group lookup
  now accepts only the exact receipt-bound exited-but-unreaped transition.
  Lost reap ownership and live identity mismatches still fail closed.
- Linux process start-time conversion preserves clock-tick precision when
  binding receipt identity.

### Upgrade Notes

- The new acquisition and containment APIs are Rust-only in this release.
  FFI, Go, and TypeScript binding surfaces are unchanged.
- A PTY integration must install the sysprims hook instead of performing its
  own `setsid`, and must retain exclusive unreaped ownership for the unsafe
  generic adapter contract.
- No portable-PTY companion crate or consumer integration is included.

## [0.2.0] - 2026-08-26

### Added

- Owned `ContainmentGuard` APIs for process-group and Windows Job lifecycle
  management, including normal completion, explicit termination, child recovery,
  and active-guard cleanup.
- `unproven` tree-kill reliability for owned post-spawn containment with an
  observable descendant escape window.
- Structured point-in-time `Empty`, `Survivors`, or `Unknown` completion
  evidence for owned Rust containment, with platform provenance and bounded,
  fail-closed observation.
- Timeout result schema v1.1 with the expanded reliability contract.
- TypeScript descendant detail options for opt-in environment and thread
  enrichment, with default-off behavior and permission-aware results.
- Generated TypeScript public API contracts and documentation derived from
  emitted declarations, the N-API inventory, and the public C header.

### Changed

- Windows post-spawn adoption now retains the Job handle in the owned guard.
- Windows `spawn_contained` and PID-returning `spawn_in_group` fail before spawn
  until create-suspended Job assignment is available.
- Dropping an active containment guard terminates the contained tree and makes a
  bounded child reap attempt on Unix and Windows.
- TypeScript PID, process-group, signal, depth, duration, port, and filter
  inputs are validated before JavaScript coercion or native loading and are
  revalidated at the N-API boundary.
- TypeScript native behavior is exercised under Node.js 18, Node.js 22, and Bun
  1.3.3 on Linux x64, macOS arm64, and Windows x64, with package-only ARM lanes.
- Pre-1.0 minor releases may contain explicitly documented compatibility changes.

### Fixed

- The nohup working-directory/environment test now routes terminal output to
  its temporary directory instead of leaving a crate-local `nohup.out`.

### Upgrade Notes

- Rust consumers must handle `TreeKillReliability::Unproven` when exhaustively
  matching the public enum.
- Windows consumers of `spawn_in_group` must migrate to an owned guard integration.
- `ContainmentOutcome.completion` is a Rust-only observation in this release;
  Go and TypeScript do not expose an owned-containment lifecycle.
- Completion evidence does not upgrade acquisition reliability, and survivor
  PIDs are evidence only rather than safe signaling targets.
- Dependency-major upgrades are intentionally excluded from this release.
- Go and TypeScript native artifacts for all supported platforms must be
  regenerated from the final tag-target commit before publication.

## [0.1.20] - 2026-08-21

v0.1.20 pins TypeScript N-API prebuild CI to Rust 1.88.0 and resumes TypeScript npm
publication. No public API or process-control behavior changes are intended.

### Changed

- **TypeScript N-API prebuilds**: `dtolnay/rust-toolchain` in
  `.github/workflows/typescript-napi-prebuilds.yml` is pinned to **1.88.0**.

### Notes

- **v0.1.19** remains the signed GitHub and Go module release. TypeScript npm
  publication resumes on 0.1.20.
- Go prebuilt libraries are produced by the Go Bindings Prep workflow after this
  version commit is merged to `main`; do not tag v0.1.20 before that artifact PR
  merges.

## [0.1.19] - 2026-08-21

v0.1.19 is a small maintenance release. It refreshes the compatible Rust lockfile and
TypeScript `@types/node` 22.20.1. No public API or process-control behavior changes are
intended.

### Changed

- **Compatible Rust lockfile refresh**: updated crate versions within existing constraints.
  `thiserror` remains 1.0.69. napi remains 2.16.x.
- **TypeScript types**: `@types/node` 22.20.0 → 22.20.1. The `package.json` range stays
  `^22.10.0`. Node runtime policy is unchanged.

### Fixed

- **CLI signal table print**: dropped a redundant borrow that newer Clippy rejected
  (`useless_borrows_in_formatting`).

### Notes

- Signed GitHub release and Go module tags were published. TypeScript npm
  publication resumes in v0.1.20.

## [0.1.18] - 2026-07-07

v0.1.18 is a small maintenance release. It refreshes compatible dependency locks,
aligns the documented Rust baseline with the workspace's practical requirement,
updates Windows FFI dependencies, and hardens the TypeScript npm publish path. No
public API or process-control behavior changes are intended.

### Changed

- **Compatible dependency refresh**: refreshed Rust and TypeScript lockfiles,
  including `@types/node` 22.20.0, without changing Node runtime support policy.
- **Rust baseline**: set the workspace `rust-version` and public build guidance to
  Rust 1.88.0, matching the resolved dependency baseline.
- **Windows FFI dependencies**: updated `rsfulmen` to `=0.1.5` and workspace
  `windows-sys` to `0.61`; the lockfile now resolves a single `windows-sys`
  0.61.x graph, with Windows-only handle checks adjusted for pointer-typed
  `HANDLE`s.
- **TypeScript npm publishing**: the npm publish workflow now uses Node 24 and
  validates the trusted-publishing runtime floor before publishing.

### Notes

- Go prebuilt libraries are still produced by the Go Bindings Prep workflow after
  this release-prep commit is merged to `main`; do not tag v0.1.18 before that
  artifact PR merges.

## [0.1.17] - 2026-07-06

Session-spawn primitives cross the FFI boundary in v0.1.17: detached, parent-outliving
`setsid` and `nohup` spawns are now reachable from TypeScript/Bun as well as Rust. The
release also adds portable process-liveness predicates for the common "did the process I
just signalled actually stop?" workflow. The through-line is safety: structurally derived
`sid`/`pgid` for `setsid`, honest caller-context identifiers for `nohup`, `O_NOFOLLOW`
on explicit nohup output targets, and wider ADR-0011 PID validation. All changes are
additive; existing signal, PID, timeout, and process-tree behavior is unchanged, so
v0.1.16 consumers can upgrade freely.

### Added

- **`sysprims_proc::is_live(pid)` and `sysprims_proc::is_fully_gone(pid)`** — single-shot
  liveness predicates that give a portable answer to "did the process I just signalled
  actually stop?". They normalize a cross-platform divergence: an exited-but-unreaped child
  is a zombie still present in the process table on Linux but is typically already unreadable
  on macOS. `is_live` returns `false` for a zombie on every platform; `is_fully_gone`
  distinguishes an unreaped zombie (neither live nor fully gone) from a fully-reaped PID.
  Windows has no zombie state, so a PID is simply live or gone. To stay portable, `is_live`
  treats a present-but-unreadable PID (the macOS killed-but-unreaped case) as not live — a
  deliberate liveness bias for the kill-then-check pattern, not a replacement for `get_process`
  diagnostics. Both predicates reject PID 0 and PIDs above `i32::MAX` (ADR-0011).
- **Session-spawn FFI and TypeScript bindings**: added JSON C-ABI exports
  `sysprims_run_setsid` / `sysprims_run_nohup`, plus TypeScript `runSetsid` /
  `runNohup`. `runSetsid` returns structurally derived child `pid`/`sid`/`pgid`
  identifiers; `runNohup` returns the inherited caller session context and is
  supervised by child `pid`.
- **Session-spawn schemas**: added v1.0.0 config/result schemas for `runSetsid`,
  `runNohup`, and their shared session-spawn result envelope.
- **Documentation**: added ADR-0016 for the session-spawn FFI contract and promoted the
  session-safety incident writeup for easier discovery.

### Changed

- **`sysprims-session` configs**: `SetsidConfig` and `NohupConfig` now honor
  per-spawn `cwd` and inherited-environment overrides. `NohupConfig` opens an
  explicit output target with append/create semantics while rejecting a final
  symlink.
- **`get_process` documentation**: added a cross-platform note that an exited-but-unreaped
  child returns `Ok(_)` with `state == Zombie` on Linux but `Err(NotFound)` on macOS, so
  `Ok(_)` is not a portable liveness signal; points callers to the new predicates and
  `wait_pid`.
- **Uniform PID-safety validation** (ADR-0011): `get_process` / `get_process_with_options`,
  `wait_pid`, and `cpu_total_time_ns` now reject a PID above `i32::MAX` with `InvalidArgument`,
  matching `list_fds` / `ancestors` / `descendants` / `guard`. Previously they gated only on
  PID 0, so an out-of-range PID could reach a `pid as pid_t` cast (a negative/broadcast PID
  under `kill(pid, 0)`). Such PIDs are invalid regardless; well-formed callers are unaffected.

- **Pin llvm-mingw to `20260407`** across CI, release, and Go bindings prep workflows
  (`.github/workflows/ci.yml`, `.github/workflows/release.yml`,
  `.github/workflows/go-bindings.yml`). A top-level `LLVM_MINGW_VERSION` env variable replaces
  the previous `/releases/latest` API query; same sysprims commit now links against the same
  llvm-mingw toolchain on every build. Bumps require one-line edits in the three workflows.
- **Platform support docs** (`docs/standards/platform-support.md`): reconcile the shipped-
  artifact lists with release reality. `darwin-amd64` CLI tarball and `libsysprims_ffi.a` are
  now documented as legacy artifacts retained for backward compatibility, scheduled for
  removal. The "Explicitly Unsupported" section continues to document the v0.1.7 deprecation
  decision.
- **TypeScript runtime support docs**: Bun >=1.3 is documented as supported for
  the Node-API binding surface, alongside Node.js >=18.

## [0.1.16] - 2026-04-18

Windows arm64 Go binding support lands. Closes a long-standing limitation where Go consumers on
Windows arm64 had no path to link against sysprims. Also finalizes the feature-branch / PR workflow
and retires the guardian-hook commit gate.

### Added

- **Windows arm64 Go bindings** (`bindings/go`, `bindings/go/sysprims/lib/windows-arm64`):
  Prebuilt `libsysprims_ffi.a` for `aarch64-pc-windows-gnullvm` via llvm-mingw. Go cgo on Windows
  arm64 now links successfully when consumers have llvm-mingw (`aarch64-w64-mingw32-gcc` on PATH).
  Mirrors the existing windows-amd64 msys2/MinGW-w64 story with a different toolchain distribution.
- **Windows arm64 shared-mode cgo directives** (`bindings/go`): New
  `cgo_windows_arm64_shared.go` and `cgo_windows_arm64_shared_local.go` close the gap between
  shipped shared artifacts and Go linker directives, enabling `go build -tags=sysprims_shared` on
  windows/arm64.
- **Windows arm64 Go CI coverage** (`.github/workflows/ci.yml`): `test-go` now includes a native
  `windows-latest-arm64-s` matrix leg with llvm-mingw so arm64-specific cgo/linker regressions are
  caught automatically on every PR.

### Changed

- **Release pipeline** (`.github/workflows/release.yml`): windows-arm64 FFI artifacts in the
  tagged release bundle now use the GNU ABI path (`aarch64-pc-windows-gnullvm` via llvm-mingw)
  matching what Go cgo consumes. CLI continues to ship MSVC-built.
- **Release process** (`.github/workflows/`, `RELEASE_CHECKLIST.md`): Repository moves to a
  feature-branch / PR workflow with squash-merge default. The guardian-hook commit gate is
  retired in favor of PR review and protected-branch controls. Adds `make pr-final` as the
  merge-readiness gate (wraps `prepush`).

### Notes

- Windows arm64 Go consumers must install [llvm-mingw](https://github.com/mstorsjo/llvm-mingw)
  locally (pick the `*-ucrt-aarch64.zip` release) and ensure `aarch64-w64-mingw32-gcc` is on
  `PATH` before `go build`. Linux and macOS consumers need no extra toolchain.
- `aarch64-pc-windows-gnullvm` is Rust Tier 2 with host tools; the gnullvm target itself is stable.
- llvm-mingw is downloaded via GitHub's `releases/latest` in all three workflows today. Pinning to
  a specific llvm-mingw release tag is tracked as follow-up reproducibility debt.

## [0.1.15] - 2026-03-27

Guard automation and provenance release work. This cycle turns the VSCodium runaway-plugin dogfood
incident into a reusable workflow: detect hot descendants reliably, expand a matched offender to
its subtree when needed, explain where it came from, and run sysprims as a long-lived watchdog
instead of a foreground-only CLI loop.

### Added

- **GuardStep one-shot remediation primitive** (`sysprims-proc`, `sysprims-ffi`, `bindings/go`,
  `bindings/typescript`): New structured guard evaluation API for one-shot monitoring and optional
  remediation, with explicit action enablement and per-tick event output.
- **Cascade descendant remediation** (`sysprims-proc`, `sysprims-cli`, `sysprims-ffi`,
  `bindings/go`, `bindings/typescript`): `kill-descendants --cascade` and guard actions can expand
  each matched offender to its subtree so cleanup does not leave child work behind.
- **Ancestors provenance API** (`sysprims-proc`, `sysprims-cli`, `sysprims-ffi`, `bindings/go`,
  `bindings/typescript`): New ancestor-walk surface for answering "what spawned this?" across Rust,
  CLI, and bindings.
- **Managed guard loop** (`sysprims-proc`, `sysprims-cli`, `sysprims-ffi`, `bindings/go`):
  `GuardRunner` extracts the long-running loop into reusable Rust and polling-style FFI surfaces,
  with typed Go wrappers for watchdog consumers.
- **Guard daemon management** (`sysprims-cli`): `sysprims guard` gains `--daemon`,
  `--pidfile <PATH>`, `--status`, and `--stop` for background operation and pidfile-based process
  management on Unix.
- **Guard self-discovery convention** (`sysprims-proc`, `sysprims-cli`): Running guards expose a
  best-effort guard title, and sysprims process inspection normalizes matching guard cmdlines to
  `sysprims-guard:<root_pid>` for ergonomic lookup.
- **Shared runtime primitives** (`sysprims-core`): Added `now_rfc3339()`, drift-resistant `Tick`,
  and `GuardSignals` to standardize timestamps, scheduling, and signal-aware shutdown for
  long-running loops.

### Changed

- **CLI: `sysprims guard`** (`sysprims-cli`): Now runs as a thin consumer of `GuardRunner`, keeps
  observation mode as the default, and adds `--preset` guidance for `interactive`, `background`,
  and `watchdog` guard profiles.
- **Release process hardening**: v0.1.15 prep adds stronger release preflight guidance, TypeScript
  binding validation, restored clean prepush checks, and explicit CI-only policy for prebuilt
  native binding artifacts.

### Fixed

- **Guard preset override semantics** (`sysprims-cli`): Explicit `--cpu-mode lifetime` now wins
  over preset-provided sampling instead of being silently promoted to monitor mode.
- **GuardRunner FFI safety** (`sysprims-ffi`, `bindings/go`): Polling runner state is now
  synchronized in Rust and serialized in the Go wrapper, avoiding concurrent lifecycle races.
- **GuardRunner create-time validation** (`sysprims-ffi`): Runner creation now rejects static guard
  misconfiguration up front instead of creating handles that would fail forever at tick time.
- **Daemon startup acknowledgment** (`sysprims-cli`): `--daemon` now waits until the detached child
  finishes initialization before reporting success, and fails cleanly on early startup errors.

### Notes

- Unix daemon mode is implemented for v0.1.15; Windows currently returns a clear not-supported
  error directing operators to a service manager.
- Go local verification for the new FFI runner surface currently links against a freshly built
  local `sysprims-ffi` from `target/debug` until prebuilt binding artifacts are refreshed by the
  release workflow.

## [0.1.14] - 2026-02-24

Process intelligence and Go team depth. Surfaces process environment variables and thread count
through `proc_ext`, extends CPU measurement parity to all tree commands, fixes a schema compliance
bug in `pstat --pid --json`, and ships a documentation sprint targeting Go platform team adoption.

### Added

- **`proc_ext`: `ProcessOptions` with `IncludeEnv` and `IncludeThreads`** (`sysprims-proc`,
  `sysprims-ffi`, `bindings/go`, `bindings/typescript`): New opt-in fields on `ProcessInfo`
  (`env: Option<BTreeMap<String, String>>`, `thread_count: Option<u32>`). Zero cost when not
  requested. Linux: `/proc/[pid]/environ` + `/proc/[pid]/status`; macOS: `sysctl(KERN_PROCARGS2)`
  env block + `proc_taskinfo` thread count; Windows: thread count only (env deferred).
  EPERM on env read → `env: null`, no error propagation.

- **CPU mode on `descendants` and `kill-descendants`** (`sysprims-proc`, `sysprims-cli`,
  `sysprims-ffi`, `bindings/go`, `bindings/typescript`): `DescendantsConfig` gains
  `cpu_mode: CpuMode` and `sample_duration: Option<Duration>`. CLI: `--cpu-mode monitor
--sample 3s`. Found during dogfooding — 4 spinning zombie VSCodium plugin processes, only 2
  visible to lifetime mode, all 4 visible with monitor sampling. Sampled output uses new
  `descendants-result-sampled.schema.json` v1.1.0.

- **CLI: `sysprims help <topic>` subcommand** (`sysprims-cli`): Concept-level reference for
  `cpu-mode`, `signals`, and `safety` topics. Output suppressed when `SYSPRIMS_NO_HINTS=1`.

- **CLI: `after_help` examples** (`sysprims-cli`): Workflow examples added to `pstat`,
  `descendants`, and `kill-descendants` subcommands.

- **Contextual hint: `--cpu-above` without monitor mode** (`sysprims-cli`): One-line stderr hint
  suggesting `--cpu-mode monitor --sample 3s` when lifetime mode is active. Suppressed with
  `--json`, `SYSPRIMS_NO_HINTS=1`, or explicit `--cpu-mode`.

- **Rustdoc examples** (`sysprims-proc`, `sysprims-signal`, `sysprims-timeout`): `# Examples`
  block on every public function; doc tests run in CI.

- **Documentation** (`docs/guides/`): `replace-shell-outs-go.md` (DM-1),
  `process-intelligence-without-shell-outs.md` (DM-2),
  `docs/one-pagers/go-team-adoption-v0.1.14.md` (DM-3).

### Fixed

- **`pstat --pid --json` schema compliance** (`sysprims-cli`): Output now wraps in
  `SnapshotResult` envelope with `schema_id` as required by ADR-0005. Previously returned a flat
  `ProcessInfo` object — a contract violation. Process-not-found path returns empty `processes: []`
  array instead of a JSON parse error.

### Changed

- **Schema**: `process-info.schema.json` and `process-info-sampled.schema.json` bumped to v1.1.0
  (add optional `env` and `thread_count` fields — minor bump per ADR-0005).
- **Schema**: New `descendants-result-sampled.schema.json` v1.1.0 for sampled tree output (CPU
  values may exceed 100 for multi-core consumers).
- **Go pkg docs**: Updated for v0.1.14 API surface including `ProcessGetWithOptions`,
  `ProcessListWithOptions`, `DescendantsWithOptions`, and `KillDescendantsWithOptions` with CPU
  mode options.
- **README**: "As a Go Library" section updated to show `ProcessGetWithOptions` (env + threads)
  and `KillDescendantsWithOptions` (monitor CPU mode) — the primary v0.1.14 surface.
- **Developer experience**: `make fmt`, `make fmt-check`, and `make lint` now run multi-language
  goneat checks alongside strict Rust checks
  (`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`) so local quality gates
  match CI expectations.
- **Dependencies**: `rsfulmen` pinned version updated from `0.1.2` to `0.1.4` with lockfile refresh.
- **Security policy noise**: Removed stale `cargo-deny` source allowlist entries from `deny.toml`
  (`allow-git` / `allow-org`) to eliminate false-medium unmatched-source findings in security scans.
- **Repository formatting**: Non-markdown formatting normalized across workflows, schemas, role
  configs, and tooling config files using goneat v0.5.4 behavior.

---

## [0.1.13] - 2026-02-13

macOS command-line fidelity fix and binding coverage expansion.

### Fixed

- **macOS cmdline truncation** (`sysprims-proc`): `processList()` and `pstat` now return the full argument vector on macOS instead of just the process name. Uses `sysctl(CTL_KERN, KERN_PROCARGS2)` to read the actual argv from the kernel. Previously returned `["bun"]` instead of `["bun", "run", "scripts/dev.ts", "--root", "/path"]`, breaking downstream consumers that filter by command-line arguments. Includes PID safety guard, argc cap (4096), and empty-entry filtering.

### Added

- **FFI: `sysprims_proc_descendants()`** and **`sysprims_proc_kill_descendants()`** (`sysprims-ffi`): Exports v0.1.12 process tree capabilities through the C-ABI FFI layer with JSON config/result pattern
- **Go binding: `Descendants()`** and **`KillDescendants()`** (`bindings/go`): Process tree traversal and targeted subtree termination with option pattern
- **TypeScript binding: `descendants()`** and **`killDescendants()`** (`bindings/typescript`): N-API native addon for process tree operations
- **Role: `deliverylead`** (`config/agentic/roles/`): Delivery coordination role for readiness assessments and release gating

### Changed

- **Co-Authored-By email policy**: All AI model trailers now use `noreply@3leaps.net` to prevent third-party email squatting on GitHub contributor attribution

## [0.1.12] - 2026-02-06

Process tree operations & enhanced discovery release. Adds process tree traversal with ASCII visualization, surgical subtree termination, age-based filtering, and parent PID filtering.

### Added

- **CLI: `sysprims descendants`** (`sysprims-cli`)
  - List child processes of a root PID with depth control
  - ASCII tree visualization with `--tree` flag
  - Filter by name, user, CPU, memory, age, and parent PID
  - Depth control via `--max-levels N` (1 = direct children, "all" = full subtree)
- **CLI: `sysprims kill-descendants`** (`sysprims-cli`)
  - Send signals to descendants of a process without affecting parent
  - Same filter options as `descendants`
  - Safety defaults: preview mode unless `--yes`, excludes parent/self/PID1/root
  - Force override with `--force` for protected targets

- **CLI: Enhanced `sysprims pstat`** (`sysprims-cli`)
  - `--ppid <PID>` filter option for parent-based filtering
  - `--running-for <DURATION>` filter option for age-based filtering
  - Filter support extended to all existing filter options

- **CLI: Enhanced `sysprims kill`** (`sysprims-cli`)
  - All filter options (`--ppid`, `--name`, `--user`, `--cpu-above`, `--memory-above`, `--running-for`) now supported

### Fixed

- **Process Filter**: Age-based filtering now works correctly on all platforms
- **CLI Safety**: `descendants --max-levels` and `kill-descendants` now exclude parent/root/self by default
- **CLI Feature**: `descendants` accepts "all" keyword for full subtree traversal
- **Bug**: Parent process included in `kill-descendants` dry-run output (fixed with explicit exclusion)
- **Security**: Updated `time` crate from 0.3.45 to 0.3.47 (fixes RUSTSEC-2026-0009 DoS via stack exhaustion)

### Changed

- **CLI**: `descendants` output format includes level grouping and matched filter counts
- **Schema**: Added `ppid` and `running_for_at_least_secs` fields to `process-filter.schema.json`
- **Schema**: Added `descendants-result.schema.json` for `descendants` command output

---

## [0.1.11] - 2026-02-04

macOS port discovery and Bun runtime support release. Fixes `listeningPorts()` returning empty results on macOS and adds a new `ports` CLI command.

### Added

- **CLI: `sysprims ports`** (`sysprims-cli`)
  - List listening port bindings with optional filtering
  - Filter by protocol: `--protocol tcp|udp`
  - Filter by port: `--local-port 8080`
  - Output formats: `--json` (default) or `--table`
  - Includes full process info (name, PID, exe_path, cmdline)

### Fixed

- **macOS: `listeningPorts()` Reliability** (`sysprims-proc`)
  - Fixed socket fdinfo parsing that was failing due to SDK struct layout mismatch
  - Now correctly discovers TCP listeners on macOS (was returning empty results)
  - Added UID filtering to scan current-user processes only (reduces SIP/TCC noise)
  - Heuristic vinfo_stat size detection (136/144 bytes) for SDK compatibility
  - Offset-based parsing instead of fixed struct layout (future-proof)
  - Strict TCP listener filtering (`TSI_S_LISTEN` state only)

### Changed

- **TypeScript Bindings: Bun Runtime Support** (`bindings/typescript/sysprims/`)
  - Removed explicit Bun runtime block that threw an error on load
  - Bun's N-API compatibility is now leveraged directly
  - Core functionality validated: `procGet()`, `terminate()`, `listeningPorts()`

### Notes

- macOS port discovery now works for current-user processes; other users' processes are filtered with warnings
- Bun support validated by kitfly team before release

## [0.1.10] - 2026-02-03

Fast-follow polish release improving Go shared-library mode developer experience and clarifying multi-Rust FFI collision guidance.

### Added

- **Go Bindings: Developer-Local Shared Library Override** (`bindings/go/sysprims/`)
  - New build tag: `sysprims_shared_local` for local development workflows
  - Allows linking against locally-built shared libraries in `lib-shared/local/<platform>/`
  - Separates shipped prebuilt libs from developer-local overrides to eliminate linker confusion
  - Usage: `-tags="sysprims_shared,sysprims_shared_local" ./...`

### Changed

- **Go Bindings: Cleaner Default Shared Mode** (`bindings/go/sysprims/`)
  - `sysprims_shared` tag no longer searches `lib-shared/local/...` paths by default
  - Eliminates confusing linker warnings when local override directory doesn't exist
  - Prebuilt libraries remain available via `sysprims_shared` tag only

### Documentation

- **README.md**: Added explicit guidance for multi-Rust FFI collision scenarios
  - Documents duplicate symbol `_rust_eh_personality` failure mode
  - Clear tag selection guide:
    - `-tags=sysprims_shared` (glibc/macOS/Windows)
    - `-tags="musl,sysprims_shared"` (Alpine/musl)
    - `-tags="sysprims_shared,sysprims_shared_local"` (local dev override)

### Upgrade Notes

- If relying on `bindings/go/sysprims/lib-shared/local/...` implicitly with `sysprims_shared`, add the `sysprims_shared_local` tag explicitly.
- No breaking changes to existing `sysprims_shared` workflows using prebuilt libraries.

## [0.1.9] - 2026-02-01

Process visibility and batch operations release. Adds `sysprims fds` for inspecting open file descriptors and multi-PID kill for batch signal operations, completing the diagnostic and remediation toolkit.

### Added

- **CLI: `sysprims fds`** (`sysprims-cli`, `sysprims-proc`)
  - Inspect open file descriptors for any process (the `lsof` use-case, GPL-free)
  - Platform support: Linux (full paths), macOS (best-effort), Windows (not supported)
  - Filter by resource type: `--kind file|socket|pipe|unknown`
  - JSON schema-backed output (`process/v1.0.0/fd-snapshot`)
  - Library: `list_fds(pid, filter) -> FdSnapshot`
  - FFI: `sysprims_proc_list_fds(pid, filter_json, result_json_out)`
  - Bindings: Go `ListFds`, TypeScript `listFds`

- **Library: Batch Signal Operations** (`sysprims-signal`)
  - `kill_many(pids, signal) -> BatchKillResult` - Send signal to multiple processes
  - `terminate_many(pids)` - Convenience wrapper for SIGTERM batch
  - `force_kill_many(pids)` - Convenience wrapper for SIGKILL batch
  - Per-PID result tracking (succeeded/failed split)
  - All PIDs validated before any signals sent
  - FFI: `sysprims_signal_send_many(pids_json, signal, result_json_out)`
  - Bindings: Go `KillMany`, TypeScript `killMany`

- **CLI: Multi-PID Kill** (`sysprims-cli`)
  - `sysprims kill <PID> <PID> ... -s <SIGNAL>` - Batch signal delivery
  - JSON output with per-PID results (`signal/v1.0.0/batch-kill-result` schema)
  - Exit codes: 0 (all success), 1 (partial), 2 (all failed)
  - Individual failures don't abort the batch

- **Go Bindings: Shared Library Mode** (`bindings/go/sysprims/`)
  - New build tag: `sysprims_shared` for dlopen/dlsym loading patterns
  - Supported platforms: macOS, Linux (glibc), Linux musl, Windows (not Windows ARM64)
  - Musl support: `-tags="musl,sysprims_shared"` for Alpine containers
  - Rpath-based runtime resolution avoids symbol collisions when linking multiple Rust staticlibs
  - CI validates musl shared mode via Alpine container job

- **Documentation**
  - New app note: `docs/appnotes/fds-validation/` - Synthetic test cases for FD inspection
  - Updated guide: `docs/guides/runaway-process-diagnosis.md` - Now includes `fds` workflow
  - New schemas: `fd-snapshot.schema.json`, `fd-filter.schema.json`, `batch-kill-result.schema.json`

### Notes

- `sysprims fds` fills the diagnostic gap noted in v0.1.8's runaway process guide (previously required external `lsof`)
- Multi-PID kill enables surgical strikes on multiple runaway processes without loops or scripts
- Together with `pstat` and `terminate-tree`, completes the "diagnose → remediate" workflow
- Go shared library mode enables Alpine/musl consumers to avoid symbol collisions when linking sysprims alongside other Rust staticlibs

## [0.1.8] - 2026-01-29

CLI tree termination release. Adds `terminate-tree` subcommand for safe, structured termination of existing process trees, plus `pstat` sampling enhancements for runaway process diagnosis.

### Added

- **CLI: `sysprims terminate-tree`** (`sysprims-cli`)
  - Terminate an existing process tree by PID with graceful-then-kill escalation
  - Identity guards: `--require-start-time-ms`, `--require-exe-path` for PID reuse protection
  - Timing control: `--grace`, `--kill-after`, `--signal`, `--kill-signal`
  - Safety: refuses PID 1, self, or parent without `--force`
  - JSON output with `tree_kill_reliability` and `warnings`

- **CLI: `pstat` Sampling Mode** (`sysprims-cli`)
  - `--sample <DURATION>`: compute CPU rate over sampling interval (e.g., `--sample 250ms`)
  - `--top <N>`: limit output to top N processes by CPU after filtering
  - Enables "what's burning CPU right now?" investigation workflow

- **Documentation**
  - New guide: `docs/guides/runaway-process-diagnosis.md`
  - Real-world walkthrough: diagnosing and terminating runaway Electron/VSCodium plugin helpers
  - Documents surgical (single PID) vs tree termination approaches
  - Notes that SIGTERM may be ignored by runaway processes; escalate to SIGKILL

### Notes

- `terminate-tree` CLI wraps the `sysprims_timeout::terminate_tree` library function (added in v0.1.6)
- Library-level footgun protections (PID 0, MAX_SAFE_PID bounds) apply; CLI adds interactive safety guards
- Future releases will add process visibility enhancements (`fds` command) for deeper investigation

## [0.1.7] - 2026-01-26

TypeScript bindings infrastructure release. Migrates from koffi FFI to Node-API (N-API) native addon, enabling Alpine/musl support.

### Changed

- **TypeScript Bindings Architecture** (`bindings/typescript/sysprims/`)
  - Migrated from koffi + vendored C-ABI shared libraries to Node-API (N-API) native addon via napi-rs
  - Prebuilt `.node` binaries loaded from `native/` directory instead of `_lib/<platform>/libsysprims_ffi.*`
  - FFI returns `{ code, json?, message? }` internally; JS layer throws `SysprimsError` with same numeric error codes

### Added

- **Linux musl/Alpine Support** (TypeScript)
  - TypeScript bindings now work in Alpine-based containers
  - Removes the "glibc-only" limitation from v0.1.4-v0.1.6

### Notes

- **No API Changes**: Existing TypeScript imports and function calls remain unchanged
- **Build from Source**: Installing from git checkout requires Rust toolchain and C/C++ build tools
- **npm Prebuilds**: Deferred to future release pending consumer validation

## [0.1.6] - 2026-01-25

Supervisor and job manager primitives release. Teams building long-running supervisors can now spawn kill-tree-safe jobs, detect PID reuse, and cleanly terminate process trees.

### Added

- **Process Identity Fields** (`sysprims-proc`)
  - `start_time_unix_ms` and `exe_path` fields in `ProcessInfo` for PID reuse detection
  - Best-effort on all platforms: Linux (`/proc`), macOS (`libproc`), Windows (`Win32`)
  - Enables supervisors to verify a PID still refers to the expected process

- **Spawn In Group** (`sysprims-timeout`)
  - `spawn_in_group(config: SpawnInGroupConfig) -> SpawnInGroupResult`
  - Creates child in new process group (Unix) or Job Object (Windows)
  - Returns `pid`, `pgid` (Unix only; null on Windows), and `tree_kill_reliability`
  - FFI: `sysprims_spawn_in_group(config_json, *result_json_out)`
  - Bindings: Go `SpawnInGroup`, TypeScript `spawnInGroup`

- **Wait PID With Timeout** (`sysprims-proc`)
  - `wait_pid(pid, timeout) -> WaitPidResult`
  - Best-effort polling for arbitrary PIDs (not just children)
  - Returns `exited`, `timed_out`, `exit_code`, `warnings`
  - FFI: `sysprims_proc_wait_pid(pid, timeout_ms, *json_out)`
  - Bindings: Go `WaitPID`, TypeScript `waitPID`

- **Terminate Tree** (`sysprims-timeout`)
  - `terminate_tree(pid, config) -> TerminateTreeResult`
  - Graceful signal, wait, escalate to kill—as a standalone primitive
  - Independent of `run_with_timeout` for use with externally-spawned processes
  - FFI: `sysprims_terminate_tree(pid, json_config, *json_out)`
  - Bindings: Go `TerminateTree`, TypeScript `terminateTree`

- **Documentation**
  - Job Object registry documentation for Windows platform behavior

### Changed

- `ProcessInfo` schema updated to include optional `start_time_unix_ms` and `exe_path` fields
- Go and TypeScript bindings updated for new primitives

## [0.1.5] - 2026-01-24

TypeScript bindings parity release for proc/ports/signals. Node.js developers now have access to process inspection, port mapping, and signal APIs.

### Added

- **TypeScript Bindings Parity** (`bindings/typescript/sysprims/`)
  - `processList(filter?)` - list processes with optional filtering
  - `listeningPorts(filter?)` - port-to-PID mapping
  - `signalSend(pid, signal)` - send signal to process
  - `signalSendGroup(pgid, signal)` - send signal to process group (Unix)
  - `terminate(pid)` - graceful termination (SIGTERM / TerminateProcess)
  - `forceKill(pid)` - immediate kill (SIGKILL / TerminateProcess)
  - Full TypeScript type definitions for all schemas

- **CI Improvements**
  - Separated binding validation from release validation workflow
  - Clarified Go module tagging requirements in validate-release

### Changed

- **Go Prebuilt Libraries**
  - Updated all 7 platform libraries for v0.1.5

### Fixed

- **Windows Signal Tests**
  - Signal tests now use deterministic patterns: reject pid=0, spawn-and-kill for terminate/forceKill
  - Eliminates flakiness from arbitrary PIDs that may exist on CI runners

[Unreleased]: https://github.com/3leaps/sysprims/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/3leaps/sysprims/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/3leaps/sysprims/compare/v0.7.0...v0.7.2
[0.7.0]: https://github.com/3leaps/sysprims/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/3leaps/sysprims/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/3leaps/sysprims/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/3leaps/sysprims/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/3leaps/sysprims/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/3leaps/sysprims/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/3leaps/sysprims/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/3leaps/sysprims/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/3leaps/sysprims/compare/v0.2.4...v0.3.0
[0.2.4]: https://github.com/3leaps/sysprims/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/3leaps/sysprims/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/3leaps/sysprims/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/3leaps/sysprims/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/3leaps/sysprims/compare/v0.1.20...v0.2.0
[0.1.20]: https://github.com/3leaps/sysprims/compare/v0.1.19...v0.1.20
[0.1.19]: https://github.com/3leaps/sysprims/compare/v0.1.18...v0.1.19
[0.1.18]: https://github.com/3leaps/sysprims/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/3leaps/sysprims/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/3leaps/sysprims/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/3leaps/sysprims/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/3leaps/sysprims/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/3leaps/sysprims/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/3leaps/sysprims/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/3leaps/sysprims/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/3leaps/sysprims/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/3leaps/sysprims/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/3leaps/sysprims/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/3leaps/sysprims/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/3leaps/sysprims/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/3leaps/sysprims/compare/v0.1.4...v0.1.5
