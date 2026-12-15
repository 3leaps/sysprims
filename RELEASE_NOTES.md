# Release Notes

> **Note:** This file aggregates the latest 3 releases in reverse chronological order.
> For the complete release history, see `CHANGELOG.md`.
> For detailed release documentation, see `docs/releases/`.

---

## v0.7.0 - 2026-12-15

**Status:** Process Inspection Primitives (`sysprims-proc`), `ResourceUnavailable` Error Code, and Adoption Diagnostics

v0.7.0 adds five process-inspection primitives to `sysprims-proc` (Rust-first),
introduces `SysprimsError::ResourceUnavailable` (error code `9`) with
cross-language error-code mapping across Rust, Go, Python, and TypeScript, and
adds `ContainmentAdoptionError::os_error()` plus a native Windows Go `waitDrain`
regression test.

### Highlights

- **Low-overhead polling without argv reads (`ProcessOptions::without_cmdline()`, Rust-first)**:
  Skips `KERN_PROCARGS2` / `/proc/[pid]/cmdline` kernel reads completely so
  content-free monitoring daemons never pull `argv` into heap memory; rejects
  `include_env && omit_cmdline` as `InvalidArgument` on all platforms.
- **Terminal-to-process-tree correlation (`ControllingTty` + `controlling_tty(pid)`, Rust-first)**:
  3-state `#[non_exhaustive]` enum (`Attached { device: Option<String>, raw_dev: u64 }`,
  `Detached`, `Unsupported`) opt-in on `ProcessInfo.controlling_tty` via
  `ProcessOptions::with_controlling_tty()` (preserving strict
  `additionalProperties: false` on default snapshots, with per-snapshot `e_tdev`
  memoization on macOS) plus per-PID `controlling_tty(pid)`.
- **Targeted live working-directory queries (`process_cwd(pid)`, Rust-first)**:
  Resolves a process's live CWD without full-table overhead (macOS
  `PROC_PIDVNODEPATHINFO` with `symlink_metadata` `(vst_dev, vst_ino)`
  verification; Linux `/proc/[pid]/cwd` pre- and post-`read_link` `st_nlink == 0`
  check; Windows self-PID via `GetCurrentDirectoryW`, external PIDs `NotSupported`).
- **Host memory pressure on macOS (`host_memory_pressure()`, Rust-first)**:
  Reports kernel `HostMemoryPressureLevel` (`Normal`, `Warn`, `Critical`) via
  `kern.memorystatus_vm_pressure_level` without shell-outs (`NotSupported` on
  Linux and Windows).
- **Direct child PID enumeration (`child_pids(ppid)`, Rust-first)**:
  Fast, sorted, deduplicated direct children with ADR-0011 PID validation and
  explicit `NotFound` / `PermissionDenied` distinction.
- **Distinguish unlinked resources from exited processes (`SysprimsError::ResourceUnavailable`, code `9`)**:
  Path-free per `ADR-0008`, mapped consistently across Rust, Go
  (`syserror.ErrResourceUnavailable`), Python (`SysprimsErrorCode.RESOURCE_UNAVAILABLE`),
  and TypeScript (`SysprimsErrorCode.ResourceUnavailable`) without renumbering
  existing codes `0..=8` or `99`.
- **Containment diagnostics & Windows Go `waitDrain` regression test**:
  `ContainmentAdoptionError::os_error()` derives the preserved OS error code
  without adding a struct field (Windows `create_job_object()` preserves
  `GetLastError()`), and native Windows `TestWindowsWaitDrainEscapedPipeHolder`
  verifies Go `waitDrain` returns cleanly with zero leaked goroutines when an
  escaped descendant holds an inherited pipe write handle.

### Upgrade Notes

- **Source-breaking (`0.x` minor) in Rust**: `SysprimsError` adds
  `ResourceUnavailable` (code `9`), and `ProcessInfo` / `ProcessOptions` are
  now `#[non_exhaustive]`.
- See `docs/releases/v0.7.0.md` for full conformance records, coordinates, and
  verification details.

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

---

## v0.6.0 - 2026-12-09

**Status:** Process Catalog, Signal Manager, and Removal of the rsfulmen Dependency

v0.6.0 adds the `sysprims-catalog` crate and the pure-Go `catalog` package
carrying the signal and exit-code catalog from the 3leaps crucible
`process-catalog/v0` contract, introduces a pure policy reducer and runtime
`SignalManager` in Rust and Go, adds catalog lookups to Python and TypeScript,
and removes the `rsfulmen` dependency.

See `docs/releases/v0.6.0.md` for full highlights, conformance records, and
upgrade notes.
