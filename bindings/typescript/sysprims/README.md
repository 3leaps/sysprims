# sysprims (TypeScript bindings)

Cross-platform process inspection, group-by-default async timeouts, graceful
signal management (`SignalManager`), RFC 5545 recurrence
(`contract: recurrence/v0`), and identity evidence/live OS observation for
Node.js (>= 18) and Bun (>= 1.3, including standalone `bun build --compile`
binaries), backed by a lazy-loaded Rust Node-API (N-API) native addon.

## Installation

```bash
npm install @3leaps/sysprims@0.7.3
```

The package and its platform-specific native packages are published from the
verified `v0.7.3` repository tag.

## Platform Support

Supported prebuild targets:

| Platform            | npm Package                         | Status        |
| ------------------- | ----------------------------------- | ------------- |
| Linux x64 (glibc)   | `@3leaps/sysprims-linux-x64-gnu`    | Supported     |
| Linux x64 (musl)    | `@3leaps/sysprims-linux-x64-musl`   | Supported     |
| Linux arm64 (glibc) | `@3leaps/sysprims-linux-arm64-gnu`  | Supported     |
| Linux arm64 (musl)  | `@3leaps/sysprims-linux-arm64-musl` | Supported     |
| macOS arm64         | `@3leaps/sysprims-darwin-arm64`     | Supported     |
| Windows x64         | `@3leaps/sysprims-win32-x64-msvc`   | Supported     |
| Windows arm64       | `@3leaps/sysprims-win32-arm64-msvc` | Supported     |
| macOS x64 (Intel)   | —                                   | Not supported |

Runtime support:

- Node.js >= 18
- Bun >= 1.3, verified against the Node-API binding surface including standalone
  binaries built with `bun build --compile` (run without `node_modules`). On
  macOS arm64, `bun build --compile` binaries may require ad-hoc signing
  (`codesign --force --sign - <binary>`) before launch (required on Bun 1.3.3;
  exercised in CI).

The native addon is loaded lazily on first native call. Importing
`@3leaps/sysprims` succeeds even on unsupported hosts or when optional native
prebuilds are absent; calling a native API then throws a typed `SysprimsError`
(`SysprimsErrorCode.NotSupported` on unsupported platforms or
`SysprimsErrorCode.ResourceUnavailable` when the platform addon is absent)
naming the platform and expected package.

## API

See the generated [Public API Reference](docs/public-api.md) for full
signatures and exported types.

### Timeout Execution

Non-blocking subprocess execution with deadline enforcement and group
escalation on the native async worker pool (never blocks the JS event loop):

- `runWithTimeout(command, args, options)` -- returns `Promise<TimeoutResult>`

```typescript
import { runWithTimeout } from "@3leaps/sysprims";

const result = await runWithTimeout("sleep", ["10"], {
  timeoutMs: 200,
  killAfterMs: 500,
});
console.log(result.status, result.tree_kill_reliability);
```

On Windows, `runWithTimeout` wraps Rust `sysprims_timeout::run_with_timeout`,
which reports `unproven` when Job assignment succeeds and degrades to
`best_effort` on Job failures (never `guaranteed`), with `tree_kill_reliability`
present on timed-out results only. Use `spawnContained` below when fail-closed
Windows Job containment is required.

### Managed Contained Spawn

`spawnContained(argv, options?)` returns a `ContainedProcess` with async
`identity()`, `poll()`, `wait()`, `terminate()`, and `close()` methods, plus
`Symbol.asyncDispose`. `wait({ timeoutMs: 0 })` (or an omitted timeout) is
unbounded. An `AbortSignal` cancels the JavaScript wait, not the native process
or its cleanup; the native wait task can continue until its wait ends.

```typescript
import { spawnContained } from "@3leaps/sysprims";

const handle = await spawnContained(["sleep", "30"], {
  executionTimeoutMs: 5000,
  graceTimeoutMs: 100,
  killTimeoutMs: 500,
});
try {
  const snapshot = await handle.wait({ timeoutMs: 6000 });
  console.log(snapshot.leader_status);
} finally {
  await handle.close(); // A rejected close leaves the handle retryable.
}
```

Unix success reports `guaranteed` race-free acquisition and retained
group-signaling eligibility with `cooperative_group` boundary strength. This is
a cooperative process group; descendants that leave it are outside the
boundary, so `guaranteed` does not mean OS-enforced non-escape. Windows uses
creation-owned suspended Job Object startup (`CREATE_SUSPENDED`,
`AssignProcessToJobObject`, `IsProcessInJob`, `ResumeThread`) and reports
`guaranteed` with `kernel_enforced_job` boundary strength, failing closed
before user code runs if Job setup or verification fails. The handle owns
native lifecycle authority; its PID fields are diagnostic only.

The execution deadline runs natively without polling. A bounded wait returns an
active/running snapshot on timeout, including while another caller cleans up;
it does not terminate the process. A wait that itself owns cleanup may take the
configured grace/kill window to finish. A fast child first observed after its
deadline remains `completed`. `leader_status == timed_out` records execution
deadline enforcement; the separate `timed_out` field records cleanup reap timeout.

Successful close is idempotent. A failed close preserves the handle for retry.
Finalizers are a leak backstop; close explicitly for deterministic disposal.

### Graceful Shutdown (`SignalManager`)

Policy-driven signal subscriptions with shutdown grace deadlines, reload hooks,
optional double-tap force-exit, and sticky stop that restores prior
dispositions:

- `SignalManager`, `SignalManagerReducer`, `SignalManagerError`,
  `signalManagerDoubleTapDefaults` (configured with the `SignalManagerPolicy`
  type; `SignalManager` also implements `[Symbol.dispose]()`)

### Recurrence (`contract: recurrence/v0`)

Deterministic RFC 5545 schedule expansion backed by an embedded IANA TZDB
bundle (`2026e`):

- `RecurrenceRule`, `RecurrenceRefusal`, `RecurrenceQueryError`,
  `RECURRENCE_REFUSAL_REASONS`
- `tzdbVersion()`, `recurrenceContract()`, `recurrenceCorpusDigest()`

### Identity Evidence & Live Observation (`identity-evidence/v0`, `identity-evidence-request/v0`)

Portable report and request admission, canonical digests, possession-proof
transcripts, atomic dual-key replay protection, and live OS process/host
observation:

- **Report admission & comparison**: `admitReportBytes`,
  `admitAndValidateReport`, `compareHostIdentifiers`,
  `compareNativeObservations`
- **Live OS observation**: `collectHostIdentifier`, `collectProcessIdentifier`,
  `observeProcess`, `buildObservationReport`
- **Request building & fail-closed admission**: `admitRequestBytes`,
  `validateRequestShape`, `isValidFreshValueToken`, `computePublicKeyDigest`,
  `computeRequestDigest`, `buildPossessionProofTranscript`,
  `buildIdentityEvidenceRequest`, `admitIdentityEvidenceRequest`,
  `admitIdentityEvidenceRequestValue`, `InMemoryReplayStore`,
  `evidenceConstants`, `EvidenceError`

Core evidence helpers carry zero asymmetric cryptography dependencies (callers
supply a verifier callback and durable replay store when enabling a proof
suite; `InMemoryReplayStore` is single-process only). Observation-only host and
process identifiers are not secrets or authentication. See
[Getting Started with Identity Evidence](https://github.com/3leaps/sysprims/blob/main/docs/guides/identity-evidence-getting-started.md).

### Process Inspection & Host Load

- `procGet(pid, options?)`
- `processList(filter?, options?)`
- `hostLoad()`
- `parseHostLoadSnapshot(rawJson)`
- `ancestors(pid, options?)`
- `descendants(pid, options?)`
- `listFds(pid, filter?)`
- `listeningPorts(filter?)`
- `waitPID(pid, timeoutMs)`

Note: the five `v0.7.0` process-inspection primitives (controlling TTY, live
CWD, direct child PIDs, standalone host memory pressure, and `omit_cmdline`)
are currently Rust and pure Go only (macOS memory pressure level is exposed in
TypeScript through `hostLoad().pressure.memory_level`). See the
[Capability Matrix and Evaluation Guide](https://github.com/3leaps/sysprims/blob/main/docs/guides/capability-matrix.md).

`descendants(pid, options?)` collects environment and thread details only when
`includeEnv` or `includeThreads` is explicitly enabled. These options are off by
default. Environment values may contain secrets, platform permissions can limit
the available detail, and enriching an entire process tree can increase result
size and latency.

### Guard And Tree Operations

- `guardStep(config)`
- `killDescendants(pid, signal?, options?)`
- `terminateTree(pid, config?)`

### Signal Operations

- `signalSend(pid, signal)`
- `signalSendGroup(pgid, signal)`
- `terminate(pid)`
- `forceKill(pid)`
- `killMany(pids, signal)`
- `terminateMany(pids)`
- `forceKillMany(pids)`

### Process Catalog

Read-only lookups over the pinned crucible `process-catalog/v0` tables (no
process control). Lookup failures throw `CatalogError`, whose `code` is the
catalog error code (for example `unknown_signal`) and whose message starts with
it. Argument type and range failures throw `SysprimsError` (`InvalidArgument`).

- `catalogSource()`, `listCatalogSignals()`, `shellPresentation()`
- `resolveSignal(query)`, `resolveSignalNumber(platform, number)`
- `exitCodeInfo(codeOrName)`, `mapBsdToFulmen(code)`, `mapFulmenToBsd(code)`
- `compareProfileCode(code, leftProfile, rightProfile)`
- `shellSignalExitCode(signalId, platform)`
- `interpretObservedExit(kind, value, platform)`

String arguments cross Node-API as UTF-8: a lone UTF-16 surrogate in a
JavaScript string is replaced with U+FFFD before the lookup, so such input
never matches a catalog name and is reported as a lookup failure.

### Spawn Operations

- `spawnInGroup(config)`
- `runSetsid(config)`
- `runNohup(config)`

### Self Introspection

- `selfPGID()`
- `selfSID()`

## Session Spawn Notes

`runSetsid` and `runNohup` take `argv: string[]`; `argv[0]` is the executable.
They do not accept a shell command string.

`runSetsid({ wait: false })` returns a spawned child PID with `sid` and `pgid`
derived structurally from that PID. `runNohup` does not create a new session:
it returns the caller session/process-group context inherited by the child.
Supervise a `runNohup` child by `pid`; do not process-group-signal the returned
`pgid`.

Detached children inherit the caller environment, with `env` entries merged as
overrides. They can outlive the caller, so scrub secrets from the caller
environment before spawning when needed. `runNohup` opens an explicit
`output_file` with append/create semantics and rejects a final symlink. `wait:
true` blocks the calling thread.

## Safety

These bindings call into a process-control library. Validate PIDs from external
input and avoid process-group signalling unless the target group is explicitly
owned and understood.

## Development

For local development from this repository:

```bash
npm install
npm run build
npm run build:test
```

Native prebuild artifacts are produced by the repository release workflows.

### Repository Public API Drift Checks

The checked-in [public API reference](docs/public-api.md) is generated from
emitted declarations and checked against the reviewed capability contract and
the N-API inventory.

These are repository-development commands. The generator scripts are not part
of the published runtime package.

```bash
npm run api:generate      # update docs/public-api.md
npm run api:check         # generate in a temporary directory and compare
npm run api:check:native  # also require and inspect a built local addon
```

Run `npm run build:native` before `api:check:native`. The regular check inspects
the addon automatically when one is available and otherwise validates the
static, source-independent N-API contract used by pull requests without native
artifacts.

`make typescript-api-check` remains a standalone repository target rather than
part of `make check`: the general Rust gate does not install Node dependencies.
Pull-request CI installs dev tooling with `npm install --omit=optional` before
the drift check because release-prep branches reference same-version platform
packages before those packages exist in the npm registry.
