# sysprims

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust: 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)

**Reliable process control without license toxicity.**

sysprims provides GPL-free, cross-platform process utilities that can be statically or dynamically linked into your applications. When you need process control primitives but can't accept copyleft obligations, sysprims offers a straightforward solution.

**Lifecycle Phase**: `alpha` | See [RELEASE_NOTES.md](RELEASE_NOTES.md) for current version

## The Problem

You're building software that needs to spawn processes with timeouts, send signals, or inspect running processes. Your options:

1. **Shell out to GNU coreutils** — GPL licensed, can't statically link without license concerns
2. **Reimplement from scratch** — Time-consuming, platform-specific edge cases everywhere
3. **Accept a Unix-only CLI** — GNU `timeout` 9.11 and uutils already group-signal by default, but that does not give you Windows Job Objects, typed reliability receipts, or an embeddable license-clean library

## What sysprims Offers

- **GPL-free**: MIT/Apache-2.0 dual licensed. Link statically or dynamically without copyleft concerns.
- **Group-by-default**: Timeout acquires a dedicated group and targets every
  cooperative member through final escalation, with explicit reliability
  reporting.
- **Cross-platform**: Linux (musl + glibc), macOS (arm64), Windows (x64 + arm64) from a single API.
- **Library-first**: Embed directly in Rust, Go, Python, or TypeScript. CLIs are thin wrappers.

### Group-by-Default: The Core Difference

GNU coreutils 9.11 and uutils `timeout` already call `setpgid` and signal the
process group by default (`--foreground` opts out). sysprims is not a Unix
"GNU leaves orphans" replacement for that CLI behavior.

What sysprims adds:

- **Windows Job Objects**: prepared, exact-process assignment before first
  execution, with typed boundary strength (`kernel_enforced_job` vs unknown)
- **Typed reliability receipts**: `TreeKillReliability` (including
  `best_effort` degradation) in structured output so automation can detect it
- **Embeddable library**: MIT/Apache-2.0, with Go, Python, and TypeScript
  bindings — not a GPL CLI you shell out to

**Typical spawn without grouping:**

```
Parent spawns Child
Child spawns Grandchildren
Parent times out, kills Child
Grandchildren continue running as orphans
→ CI jobs hang "after timing out"
→ Zombie processes in containers
→ Resource leaks in long-running services
```

**sysprims behavior:**

```
Parent spawns Child in new process group (Unix) / Job Object (Windows)
Child spawns cooperative Grandchildren (inherited group/job)
Parent times out, signals entire group/job
→ In-group processes are targeted together
→ Group cleanup is observable
```

On Unix, owned spawns use a `setsid` hook with a sealed same-spawn receipt and
signal through the retained guard with `killpg`. PID-only compatibility paths
cannot retain that proof and report `best_effort`. A process group is
cooperative containment: descendants can later leave it, so `guaranteed`
describes acquisition and group-signaling eligibility rather than OS-enforced
non-escape. Escape via `setsid` or double-fork is untested; this document does
not claim those descendants are reaped. On Windows, creation-owned Job
assignment before first execution (used by Rust `spawn_contained_spec`, Go
`SpawnContained`, Python `spawn_contained`, TypeScript `spawnContained`, and
pure-Go `timeout.RunWithTimeoutContext(GroupByDefault)`) reports `guaranteed`
with `kernel_enforced_job` (or `ReliabilityGuaranteed` for Go `timeout`) and
fails closed before user code runs if Job setup, assignment, or `IsProcessInJob`
verification fails. Post-spawn adoption reports unknown boundary strength. Job
Objects use `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` without either breakaway mode.
Rust `sysprims_timeout::run_with_timeout` on Windows (and the Python/TypeScript
`run_with_timeout` / `runWithTimeout` wrappers over it) reports `unproven` when
Job assignment succeeds and degrades to `best_effort` when it fails (it never
reports `guaranteed`), and `tree_kill_reliability` is present only on timed-out
results (`TimeoutOutcome::Completed` carries no reliability field). See
[ADR-0003](docs/decisions/ADR-0003-group-by-default.md) and the
[Capability Matrix and Evaluation Guide](docs/guides/capability-matrix.md).

## Who Should Use This

**Platform Engineers**: You need process utilities in your tooling but can't introduce GPL dependencies. sysprims gives you the primitives without the license overhead.

**Library Authors**: You're building something that spawns subprocesses and need reliable cleanup. Depend on sysprims instead of shelling out to `timeout` or reimplementing signal handling.

**Enterprise Teams**: Your legal department has opinions about copyleft licenses in your software supply chain. sysprims is designed for environments where license hygiene matters.

**Large OSS Projects**: You want to avoid license toxicity debates in your contributor community. MIT/Apache-2.0 is unambiguous.

## Quick Start

### v0.7.3 Release Coordinates

The core release and its language packages share version `0.7.3`, but each
ecosystem resolves that version through its own coordinate. Publication
workflows run from the verified core tag.

| Surface                              | Pin                                                                                                                                                                        |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rust crates                          | `sysprims-catalog`, `sysprims-core`, `sysprims-evidence`, `sysprims-signal`, `sysprims-session`, `sysprims-proc`, `sysprims-timeout`, and `sysprims-recurrence` at `0.7.3` |
| Rust workspace                       | Repository tag `v0.7.3`                                                                                                                                                    |
| Go module (pure Go, `CGO_ENABLED=0`) | `github.com/3leaps/sysprims/{catalog,syserror,signal,session,timeout,proc,evidence,procobserve}@v0.7.3`                                                                    |
| Go recurrence module                 | `github.com/3leaps/sysprims/go/recurrence@v0.7.3`                                                                                                                          |
| Python                               | `pip install sysprims==0.7.3`                                                                                                                                              |
| TypeScript                           | `npm install @3leaps/sysprims@0.7.3`                                                                                                                                       |
| PTY adapter                          | A separate [`sysprims-pty`](https://github.com/3leaps/sysprims-pty) release; use the core revision recorded by that companion release                                      |

The canonical `v0.7.3` and path-prefixed `go/recurrence/v0.7.3` tags identify the same
core commit. `sysprims-pty` has an independent version and tag lifecycle; it is
not included in the core tag. Only the eight Rust library crates are published
to crates.io; the CLI, TypeScript N-API crate, and Python `PyO3`
crate are release-built but not published as Rust crates.

Managed contained spawn is available in Go as `SpawnContained`, in Python as
`spawn_contained`, and in TypeScript as `spawnContained`.

### As a Rust Library

```toml
[dependencies]
sysprims-timeout = "0.7.3"
sysprims-signal = "0.7.3"
sysprims-proc = "0.7.3"
```

```rust
use sysprims_timeout::{
    run_with_timeout, TimeoutConfig, TimeoutOutcome,
    GroupingMode, TreeKillReliability, SIGTERM,
};
use std::time::Duration;

let config = TimeoutConfig {
    signal: SIGTERM,
    kill_after: Duration::from_secs(10),
    grouping: GroupingMode::GroupByDefault,
    preserve_status: false,
};

match run_with_timeout("./build.sh", &[], Duration::from_secs(30), config)? {
    TimeoutOutcome::Completed { exit_status } => {
        println!("Build finished with status: {:?}", exit_status);
    }
    TimeoutOutcome::TimedOut { signal_sent, escalated, tree_kill_reliability } => {
        println!("Build timed out, sent signal {}, escalated: {}", signal_sent, escalated);
        if tree_kill_reliability == TreeKillReliability::BestEffort {
            eprintln!("Warning: tree kill may be incomplete");
        }
    }
}
```

### As a CLI

Stock macOS does not ship `timeout`. Use `sysprims timeout 30s -- cmd`,
[uutils coreutils](https://github.com/uutils/coreutils), or
`brew install coreutils` (`gtimeout`; the current formula may also expose
unprefixed `timeout`). BusyBox `timeout` is not GNU-parity. sysprims does not
install an unprefixed `timeout` on `PATH`. See
[Installing a timeout CLI](docs/guides/timeout-cli.md).

```bash
# Run command with 30 second timeout
sysprims timeout 30s -- ./long-build.sh

# Send signal to process
sysprims kill -s TERM 1234

# Run timeout with custom signal and escalation delay
sysprims timeout --signal TERM --kill-after 2s 5s -- ./long-build.sh

# List processes as JSON
sysprims pstat --json

# List processes with filters and table output
sysprims pstat --name nginx --cpu-above 5 --table

# Find actively high-CPU processes (Activity Monitor style)
sysprims pstat --cpu-mode monitor --sample "5s" --cpu-above 80 --table

# Inspect open file descriptors for a process
sysprims fds --pid 1234 --table

# Filter file descriptors by type
sysprims fds --pid 1234 --kind socket --json

# List listening ports
sysprims ports --table

# Filter by protocol and port
sysprims ports --protocol tcp --local-port 8080 --json

# Capture read-only host load, memory, pressure, and Linux cgroup v2 snapshot
sysprims host-load --json
```

### Common Patterns

#### Finding Runaway/High-CPU Processes

The default CPU measurement (`--cpu-mode lifetime`) takes an instantaneous snapshot, which may miss processes that spike between measurements. For finding actively consuming processes like Activity Monitor shows, use `--cpu-mode monitor` with sampling:

```bash
# Find processes actively using CPU (matches Activity Monitor behavior)
sysprims pstat --cpu-mode monitor --sample "5s" --cpu-above 80 --table

# Kill high-CPU descendants of a process (e.g., runaway IDE plugins)
sysprims kill-descendants 1234 --cpu-mode monitor --sample "3s" --cpu-above 90 --signal KILL --yes

# Find long-running processes that have accumulated high CPU time
sysprims pstat --cpu-above 50 --running-for "10m" --table
```

**Why monitor mode?** Activity Monitor and `top` show sustained CPU usage averaged over time. The default `lifetime` mode measures CPU at a single instant, which can miss bursty processes between spikes. Use `--cpu-mode monitor --sample "5s"` to catch intermittent high-CPU processes.

#### Process Tree Operations

```bash
# View process hierarchy with ASCII tree
sysprims descendants 7825 --tree

# Find high-CPU descendants of a parent
sysprims descendants 7825 --cpu-above 80 --tree

# Kill all descendants of a process (parent survives)
sysprims kill-descendants 7825 --yes

# Kill only high-CPU descendants (surgical cleanup)
sysprims kill-descendants 7825 --cpu-above 90 --signal KILL --yes

# Preview what would be killed (dry-run)
sysprims kill-descendants 7825 --cpu-above 80 --dry-run
```

#### Process Inspection Workflow

```bash
# 1. Find high-CPU processes
sysprims pstat --cpu-mode monitor --sample "5s" --cpu-above 50 --sort cpu --table

# 2. Inspect what files they have open
sysprims fds --pid <PID> --kind file --json

# 3. Check their process tree
sysprims descendants <PID> --tree

# 4. Terminate surgically (just the problematic descendants)
sysprims kill-descendants <PID> --cpu-above 80 --signal KILL --yes
```

### Exit Codes

| Condition                                    | Exit Code         |
| -------------------------------------------- | ----------------- |
| Command completed (default)                  | 0                 |
| Command completed (with `--preserve-status`) | Child's exit code |
| Command timed out                            | 124               |
| sysprims itself failed                       | 125               |
| Command not executable                       | 126               |
| Command not found                            | 127               |
| Killed by signal N                           | 128+N             |

## Modules

### sysprims-timeout

Process execution with deadlines and receipt-proven group signaling.

```rust
use sysprims_timeout::{run_with_timeout, run_with_timeout_default, TimeoutConfig, GroupingMode};
use std::time::Duration;

// Quick usage with defaults (SIGTERM, 10s escalation, group-by-default)
let result = run_with_timeout_default("make", &["build"], Duration::from_secs(300))?;

// Or configure explicitly
let config = TimeoutConfig {
    grouping: GroupingMode::Foreground,  // Opt out of owned group signaling
    ..Default::default()
};
let result = run_with_timeout("make", &["build"], Duration::from_secs(300), config)?;
```

### sysprims-signal

Cross-platform signal dispatch.

```rust
use sysprims_signal::{kill, kill_by_name, killpg, match_signal_names, terminate, force_kill, SIGTERM};

// Send specific signal (constants from the generated process catalog)
kill(pid, SIGTERM)?;

// Platform-agnostic helpers
terminate(pid)?;    // SIGTERM on Unix, TerminateProcess on Windows
force_kill(pid)?;   // SIGKILL on Unix, TerminateProcess on Windows

// Resolve by name (accepts "SIGTERM", "TERM", "term")
kill_by_name(pid, "TERM")?;

// List available signals matching a glob pattern
let matches = match_signal_names("SIGT*");

// Process group operations (Unix only)
#[cfg(unix)]
killpg(pgid, SIGTERM)?;
```

**Signal mapping:**

| Signal          | Linux/macOS | Windows                                |
| --------------- | ----------- | -------------------------------------- |
| TERM            | SIGTERM     | TerminateProcess                       |
| KILL            | SIGKILL     | TerminateProcess                       |
| INT             | SIGINT      | GenerateConsoleCtrlEvent (best-effort) |
| HUP, USR1, USR2 | Native      | Not supported (returns error)          |

Note: On Windows, `SIGINT` delivery is best-effort and depends on console
attachment and process group membership.

**Graceful shutdown (`SignalManager`):** Available across Rust
(`sysprims_signal::manager`), pure Go (`signal`), Python, and TypeScript with
policy-driven subscriptions (policy reducer verified against 36 shared
conformance vectors), optional double-tap force-exit, shutdown grace deadlines,
and sticky stop that restores prior dispositions.

**Standalone catalog (`sysprims-catalog`):** Signal and exit-code tables are
also available standalone in `sysprims-catalog` (`no_std`, zero dependencies,
`forbid(unsafe_code)`), the pure-Go `catalog` package, Python, and TypeScript.

### sysprims-proc

Process inspection, enumeration, controlling-terminal and working-directory
queries, host memory pressure, and open file descriptor visibility.

```rust
use sysprims_proc::{
    child_pids, controlling_tty, get_process_with_options, host_memory_pressure,
    list_fds, process_cwd, snapshot, snapshot_filtered, snapshot_with_options,
    FdFilter, FdKind, ProcessFilter, ProcessOptions,
};

// Get all processes
let snap = snapshot()?;
for proc in &snap.processes {
    println!("{}: {} ({}% CPU)", proc.pid, proc.name, proc.cpu_percent);
}

// Filter processes
let filter = ProcessFilter {
    name_contains: Some("nginx".into()),
    cpu_above: Some(10.0),
    ..Default::default()
};
let filtered = snapshot_filtered(&filter)?;

// Get process with optional env + thread count
let info = get_process_with_options(
    pid,
    ProcessOptions::default().with_env().with_threads(),
)?;
println!("threads: {:?}", info.thread_count);
println!("NODE_ENV: {:?}", info.env.as_ref().and_then(|e| e.get("NODE_ENV")));

// Metadata-only snapshot skipping argv kernel reads, with opt-in controlling TTY (Rust & Go)
let fast_snap = snapshot_with_options(
    ProcessOptions::default().without_cmdline().with_controlling_tty(),
)?;

// Direct children, controlling TTY, live CWD, and host memory pressure (Rust & Go)
let children = child_pids(pid)?;
let tty = controlling_tty(pid)?;            // Attached | Detached | Unsupported (Windows)
let cwd = process_cwd(pid)?;                // Err(ResourceUnavailable) if directory was unlinked
let pressure = host_memory_pressure()?;     // Normal | Warn | Critical (macOS; NotSupported elsewhere)

// Inspect open file descriptors (Linux/macOS)
let fd_filter = FdFilter { kind: Some(FdKind::File) };
let fds = list_fds(pid, Some(&fd_filter))?;
for fd in &fds.fds {
    if let Some(path) = &fd.path {
        println!("FD {}: {}", fd.fd, path);
    }
}
```

**CLI:**

```bash
# Process listing
sysprims pstat [OPTIONS]
sysprims pstat --json                          # JSON output (default)
sysprims pstat --table                         # Human-readable table
sysprims pstat --pid 1234                      # Single process by PID
sysprims pstat --name nginx --cpu-above 10    # Filter by name and CPU
sysprims pstat --sort cpu                      # Sort by CPU usage

# Open file descriptor inspection
sysprims fds --pid 1234                        # List all FDs
sysprims fds --pid 1234 --table                # Human-readable table
sysprims fds --pid 1234 --kind file --json     # Filter by type
```

**Filter options:**

| Option                     | Description                                                                          |
| -------------------------- | ------------------------------------------------------------------------------------ |
| `--pid <PID>`              | Show only a specific process                                                         |
| `--name <NAME>`            | Filter by name (substring, case-insensitive)                                         |
| `--user <USER>`            | Filter by username                                                                   |
| `--ppid <PID>`             | Filter by parent PID                                                                 |
| `--cpu-above <PERCENT>`    | Filter by minimum CPU usage                                                          |
| `--cpu-mode <MODE>`        | CPU measurement: `lifetime` (default, instant) or `monitor` (Activity Monitor style) |
| `--sample <DURATION>`      | Sample CPU over interval (e.g., "5s") - use with `monitor` mode                      |
| `--memory-above <KB>`      | Filter by minimum memory in KB                                                       |
| `--running-for <DURATION>` | Filter by minimum process age (e.g., "10m", "2h")                                    |
| `--sort <FIELD>`           | Sort by: pid, name, cpu, memory (default: pid)                                       |

### sysprims-recurrence

Deterministic RFC 5545 schedule expansion (`contract: recurrence/v0`) backed by
an embedded IANA TZDB bundle (`2026e`, 446 zones), so schedules expand
identically without host `TZ`/`ZONEINFO` drift across Rust
(`sysprims-recurrence`), pure Go (`go/recurrence`), Python (`RecurrenceRule`),
and TypeScript (`RecurrenceRule`). See [Recurrence rules](docs/recurrence.md).

### sysprims-evidence & procobserve

Consistent, fail-closed `identity-evidence/v0` and
`identity-evidence-request/v0` wire/value admission, canonical digests,
possession-proof transcripts, atomic dual-key replay protection, and live OS
host/process observation across Rust (`sysprims-evidence` +
`sysprims-proc::observation`), pure Go (`evidence` + `procobserve`), Python, and
TypeScript. Core evidence libraries carry zero asymmetric cryptography
dependencies; callers supply a verifier callback and durable replay store when
enabling a proof suite. See
[Getting Started with Identity Evidence](docs/guides/identity-evidence-getting-started.md).

## Platform Support

See [Platform Support Matrix](docs/standards/platform-support.md) for the canonical reference.

| Platform            | Target                       | Status    |
| ------------------- | ---------------------------- | --------- |
| Linux x64 (glibc)   | `x86_64-unknown-linux-gnu`   | Supported |
| Linux x64 (musl)    | `x86_64-unknown-linux-musl`  | Supported |
| Linux arm64 (glibc) | `aarch64-unknown-linux-gnu`  | Supported |
| Linux arm64 (musl)  | `aarch64-unknown-linux-musl` | Supported |
| macOS arm64         | `aarch64-apple-darwin`       | Supported |
| Windows x64         | `x86_64-pc-windows-msvc`     | Supported |
| Windows arm64       | `aarch64-pc-windows-msvc`    | Supported |

**Not supported**: macOS x64 (Intel Macs) - end-of-life hardware (a legacy CLI archive and PyPI wheel remain published for backward compatibility; no npm platform package is published for `darwin-x64`).

For a full four-language by OS breakdown and honest-boundary notes, see the
[Capability Matrix and Evaluation Guide](docs/guides/capability-matrix.md).

**Go packages (`CGO_ENABLED=0`)**: All Go packages under `github.com/3leaps/sysprims` (`catalog`, `syserror`, `signal`, `session`, `timeout`, `proc`, `evidence`, `procobserve`, and `go/recurrence`) are pure Go and require no C toolchain or prebuilt static libraries on any platform.

### Feature Parity

| Feature              | Linux               | macOS                                                            | Windows                                  |
| -------------------- | ------------------- | ---------------------------------------------------------------- | ---------------------------------------- |
| Process tree kill    | setsid/killpg       | setsid/killpg                                                    | Job Objects                              |
| Signal TERM/KILL     | Native              | Native                                                           | Mapped                                   |
| Signal INT           | Native              | Native                                                           | Best-effort                              |
| Signal HUP/USR1/2    | Native              | Native                                                           | Not supported                            |
| Process enumeration  | /proc               | libproc                                                          | Toolhelp32                               |
| Port enumeration     | /proc/net/\*        | libproc (current user)                                           | IP Helper API (TCP/UDP)                  |
| Controlling TTY      | `/proc/[pid]/stat`  | `e_tdev` (Rust `devname_r`; Go `/dev` `lstat`)                   | `Unsupported`                            |
| Process CWD          | `/proc/[pid]/cwd`   | `PROC_PIDVNODEPATHINFO`                                          | Self-PID (`NotSupported` external)       |
| Host memory pressure | `NotSupported`      | `kern.memorystatus_vm_pressure_level`                            | `NotSupported`                           |
| Host load & pressure | `/proc` + cgroup v2 | `sysctl` (`hw.logicalcpu`, `vm.loadavg`, `hw.memsize`, pressure) | `GlobalMemoryStatusEx`, processor groups |
| Direct child PIDs    | `/proc`             | Rust `libproc`; Go raw `proc_info`                               | Toolhelp32                               |

## Language Packages and Bindings

| Language   | Implementation             | Package                                                                                                 |
| ---------- | -------------------------- | ------------------------------------------------------------------------------------------------------- |
| Go         | Pure Go (`CGO_ENABLED=0`)  | `github.com/3leaps/sysprims/{catalog,syserror,signal,session,timeout,proc,evidence,procobserve}@v0.7.3` |
| Python     | Native PyO3 (`cp310-abi3`) | `pip install sysprims==0.7.3`                                                                           |
| TypeScript | Native N-API (`napi-rs`)   | `npm install @3leaps/sysprims@0.7.3`                                                                    |

### As a Go Library

The Go implementation is pure Go (`CGO_ENABLED=0`) under `module github.com/3leaps/sysprims`:

```go
import (
    "time"

    "github.com/3leaps/sysprims/proc"
    "github.com/3leaps/sysprims/signal"
    "github.com/3leaps/sysprims/timeout"
)

// Example target PID
pid := uint32(1234)

// Send signal to process
_ = signal.Kill(pid, signal.SIGTERM)

// Run command with timeout
result, err := timeout.RunWithTimeout(
    "make", []string{"build"},
    5*time.Minute,
    timeout.DefaultTimeoutConfig(),
)

// Map listening port to owning process
proto := proc.ProtocolTCP
port := uint16(8080)
snap, _ := proc.ListeningPorts(&proc.PortFilter{
    Protocol:  &proto,
    LocalPort: &port,
})
_ = snap

// Get process with opt-in fields (env + thread_count)
info, _ := proc.GetProcessWithOptions(pid, &proc.ProcessOptions{
    IncludeEnv:     true,
    IncludeThreads: true,
})
_ = info
_ = result
_ = err

// Find and kill actively hot descendants (monitor sampling)
cpu := 90.0
killResult, _ := proc.KillDescendantsWithOptions(pid, &proc.KillDescendantsOptions{
    Signal:         signal.SIGKILL,
    CpuMode:        proc.CpuModeMonitor,
    SampleDuration: 3 * time.Second,
    Filter: &proc.ProcessFilter{
        CPUAbove: &cpu,
    },
})
_ = killResult
```

For a migration-focused walkthrough, see `docs/guides/replace-shell-outs-go.md`.

### As a Python Library

```python
import os
import sysprims

# Inspect the current process and run a command with group-by-default timeout
me = sysprims.proc_get(os.getpid())
result = sysprims.run_with_timeout("sleep", ["10"], timeout_ms=200)
print(me["name"], result["status"])
```

Prebuilt `cp310-abi3` wheels are published on PyPI for 8 targets (7 supported:
Linux glibc/musl x64 & arm64, macOS arm64, Windows x64 & arm64, plus legacy
macOS x64) alongside a source distribution (`sdist`). See
[bindings/python/README.md](bindings/python/README.md) for the full capability
list.

### As a TypeScript Library

```typescript
import {
  processList,
  listeningPorts,
  terminate,
  procGet,
} from "@3leaps/sysprims";

// Get process info by PID (with optional env + thread count)
const proc = procGet(process.pid, { includeEnv: true, includeThreads: true });
console.log(`Process ${proc.pid}: ${proc.name}`);
console.log(`NODE_ENV: ${proc.env?.NODE_ENV}`);

// List processes matching a filter
const nginx = processList({ name_contains: "nginx" });

// Map listening port to owning process
const http = listeningPorts({ local_port: 8080 });

// Gracefully terminate a process
terminate(pid);
```

**Note:** TypeScript bindings support Node.js >= 18 and Bun >= 1.3 (including
standalone `bun build --compile` binaries without `node_modules`) with lazy
native addon loading across Linux (glibc and musl/Alpine), macOS (arm64), and
Windows (x64 and arm64).

See [docs/guides/language-bindings.md](docs/guides/language-bindings.md) for build requirements and platform details.

## Ecosystem

sysprims integrates with the [Fulmen](https://github.com/fulmenhq) ecosystem:

- **Process catalog**: `sysprims-catalog` (Rust), the pure-Go `catalog` package, Python, and TypeScript carry the signal and exit-code tables from the 3leaps crucible `process-catalog/v0` contract as generated data. The Fulmen libraries (for example [rsfulmen](https://github.com/fulmenhq/rsfulmen)) can depend on sysprims for these primitives
- **[sysprims-pty](https://github.com/3leaps/sysprims-pty)**: separately versioned PTY adapter for prepared Unix session acquisition and create-suspended Windows Job containment
- **Go bindings**: Available with consistent signal semantics
- **Python bindings**: Available through the `cp310-abi3` `sysprims` package on PyPI
- **TypeScript bindings**: Available through the Node-API package above

This ensures signal semantics and exit codes are consistent whether you're writing Rust, Go, Python, or TypeScript.

## Prior Art

sysprims builds on the work of others in this space:

- **[uutils/coreutils](https://github.com/uutils/coreutils)** — MIT-licensed Rust rewrite of GNU coreutils. Excellent CLI tools, though focused on POSIX compatibility rather than embeddable library use.
- **[subprocess](https://crates.io/crates/subprocess)** — Process spawning library. Great for basic spawning, though without timeout/tree-kill semantics.

We're not claiming to replace these projects. sysprims fills a specific niche: embeddable, license-clean process primitives with first-class bindings and group-by-default behavior.

## Development

```bash
# Build
cargo build

# Test
cargo test

# Full quality check
make check
```

### Quality Gates

- `cargo fmt --check` — zero diff
- `cargo clippy -- -Dwarnings` — zero warnings
- `cargo test` — all tests pass
- `cargo deny check` — no GPL dependencies

## Supply Chain

sysprims is designed for environments where dependency hygiene matters:

- **License-clean**: All dependencies use MIT, Apache-2.0, or compatible licenses
- **Auditable**: Run `cargo tree` to inspect the full dependency graph
- **SBOM-ready**: Compatible with `cargo sbom`
- **No runtime network calls**: All functionality is local

```bash
# Check dependencies
cargo deny check licenses

# Audit for vulnerabilities
cargo audit

# Generate SBOM
cargo sbom > sbom.json
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. See [NOTICE](NOTICE) for project name and trademark terms.

Apache-2.0 provides explicit patent grants, which may be valuable for enterprise adoption.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and [MAINTAINERS.md](MAINTAINERS.md) for governance.

---

<div align="center">

**Built by the [3 Leaps](https://3leaps.net) team**

Part of the [Fulmen Ecosystem](https://github.com/fulmenhq)

</div>
