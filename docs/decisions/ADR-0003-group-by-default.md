# ADR-0003: Group-by-Default Process Control

> **Status**: Accepted  
> **Date**: 2025-12-31  
> **Amended**: 2026-12-22
> **Authors**: Architecture Council

## Context

Process tree management is unreliable in standard application spawning:

1. **Standard library spawn**: No automatic process group or Windows Job Object creation; killing only the direct child leaves grandchildren running as orphans
2. **Unix CLI tools**: GNU coreutils 9.11 and uutils `timeout` already call `setpgid` and signal the process group by default (`--foreground` opts out), but they are standalone Unix CLIs rather than an embeddable cross-platform library with Windows Job Objects and typed reliability receipts
3. **CI/CD impact**: Uncontained subprocess trees "time out" while background descendants continue consuming resources
4. **Container impact**: Orphaned processes prevent clean container shutdown

Cross-platform containment with observable reliability receipts is sysprims's core differentiator. We must get it right.

## Decision

### Default Behavior

`sysprims-timeout` acquires process groups (Unix) or Job Objects (Windows) by
default and targets that containment on timeout. `guaranteed` means race-free
spawn-time acquisition and group/job-signaling eligibility. A Unix process
group is cooperative containment: descendants may later change session or
group, so this is not an OS-enforced non-escape guarantee.

### Unix Implementation

```rust
// Parent, before fork: prepare a non-cloneable hook and private receipt channel.
let (hook, pending) = prepare_session_acquisition()?;

// Child, post-fork/pre-exec: exactly one async-signal-safe acquirer.
command.pre_exec(move || hook.acquire());

// Parent, after spawn: require positive same-spawn acknowledgement and bind it
// to the owned child before constructing a guaranteed guard.
let child = command.spawn()?;
let receipt = pending.into_receipt(child.id())?;
// SAFETY: this is the same child that emitted the receipt, and its adapter
// retains exclusive unreaped ownership through guard finalization.
let guard = unsafe { contain_acquired_session(child, receipt)? };

// On timeout: signal the entire group
unsafe {
    libc::killpg(child_pgid, libc::SIGTERM);
}
// Wait for kill_after duration
std::thread::sleep(kill_after);
// Escalate if still alive
unsafe {
    libc::killpg(child_pgid, libc::SIGKILL);
}
```

The sealed receipt records the structural `setsid` result
(`sid == pgid == child_pid`) with
`identifier_provenance = "setsid_structural_child_pid"`. It cannot be
constructed from a PID, boolean, enum, post-spawn observation, or another
library's testimony. The guard retains exclusive reap ownership and keeps the
leader unreaped through the final group signal, preventing PID/PGID reuse.
Legacy PID-returning group spawn paths may still use pre-exec `setpgid`; they do
not provide a receipt for an external owned child and therefore report
`best_effort`, never `guaranteed`.

### Windows Implementation

```rust
// Create Job Object with termination semantics
let job = unsafe { CreateJobObjectW(null_mut(), null()) };

let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
unsafe {
    SetInformationJobObject(
        job,
        JobObjectExtendedLimitInformation,
        &info as *const _ as *const c_void,
        size_of_val(&info) as u32,
    );
}

// Assign the owned process capability to the job. Post-spawn assignment is
// explicitly unproven because descendants may escape before this call.
unsafe {
    AssignProcessToJobObject(job, child_handle);
}

// On timeout: terminate the owned job, then reap the retained child
unsafe {
    TerminateJobObject(job, 1);
}
```

An owned Windows spawn is guaranteed only when the child is created suspended,
assigned to the Job, and then resumed. Until that seam exists, the owned spawn
API fails before spawning. The post-spawn adoption API returns an owned guard
with `tree_kill_reliability = "unproven"`. PID-returning spawn APIs cannot carry
the Job capability and therefore fail closed on Windows.

### Owned Guard Lifecycle

The containment guard retains both the child reap capability and the bound
process group or Job. Normal completion is observed without reaping the leader;
the guard first cleans remaining descendants, then reaps and permits the child
adapter to be released. Dropping an active guard kills the containment and makes
a bounded attempt to reap the child on Unix and Windows.

### Fallback Behavior

Fail-closed vs best-effort degradation differs by API surface and language twin:

| Operation                                                                            | Unix                                           | Windows                                                                                                                                                                      |
| ------------------------------------------------------------------------------------ | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Managed / owned containment (`SpawnContained` in Go, `spawn_contained_spec` in Rust) | Fails closed if session acquisition fails      | Fails closed before `ResumeThread` if Job creation, assignment, or `IsProcessInJob` fails                                                                                    |
| Pure-Go `timeout.RunWithTimeoutContext` (`GroupByDefault`)                           | Fails closed if `setsid` session receipt fails | Fails closed before `ResumeThread` via `CREATE_SUSPENDED` + `AssignProcessToJobObject` + `IsProcessInJob` (`guaranteed`); `GroupingMode::Foreground` is the explicit opt-out |
| Rust `sysprims_timeout::run_with_timeout` (`GroupByDefault`)                         | Fails closed on pre-exec group setup failure   | Retains legacy `best_effort` degradation when Job creation/assignment fails (tracked separately; no cross-language parity claimed until aligned)                             |

Where legacy timeout operations still degrade when group/job creation fails, they:

1. Log warning
2. Proceed with direct child process only
3. Set `tree_kill_reliability = "best_effort"` in output
4. Document degradation in result

### Observable Output

```json
{
  "status": "timeout",
  "grouping_requested": "group_by_default",
  "grouping_effective": "group_by_default",
  "tree_kill_reliability": "guaranteed" // or "unproven" / "best_effort"
}
```

### Opt-Out

Users can opt out with:

- CLI: `--foreground` flag
- Library: `GroupingMode::Foreground`

```rust
let config = TimeoutConfig {
    grouping: GroupingMode::Foreground,  // Don't create process group
    ..Default::default()
};
```

### Testing Requirement

Every platform CI job **must** include group-cleanup coverage:

1. Spawn child that creates 10 grandchildren
2. Cooperative grandchildren remain in the acquired group
3. `sysprims-timeout` signals the group within deadline
4. Assert: no in-group processes remain

Hostile detach/non-escape boundary cases run only in the disposable-container
`make test-diabolical` target. Those cases document that a descendant which
successfully leaves a Unix group is outside the group-signaling contract.

This is non-negotiable; it's the core differentiator.

## Consequences

### Positive

- CI jobs actually terminate on timeout
- Containers can shut down cleanly
- Resource leaks from cooperative in-group descendants are prevented
- Explicit containment receipts and cross-platform Windows Job Object support beyond Unix CLI process-group defaults

### Negative

- Slightly more complex spawn path
- Windows Job Object limitations on older systems
- Users with specific process group needs must opt out

### Neutral

- JSON output includes reliability field
- Documentation must explain behavior clearly
- Benchmarks should measure overhead

## Alternatives Considered

### Alternative 1: Opt-In Tree Kill

Make tree kill a flag (`--kill-tree`) rather than default.

**Rejected**: The default should be the safe behavior. Most users expect timeout to actually stop everything.

### Alternative 2: SIGKILL Only

Skip SIGTERM and go straight to SIGKILL.

**Rejected**: Graceful shutdown should be attempted first. SIGTERM allows cleanup handlers.

### Alternative 3: Platform Parity via Abstraction Layer

Create unified abstraction hiding all platform differences.

**Rejected**: Platform differences are real and should be observable. Hiding them causes subtle bugs.

### Alternative 4: Fail on Job Object Error

If Windows Job Object creation fails, fail the entire operation.

**Adopted for owned guards and pure-Go `GroupByDefault`**: APIs that promise an
owned containment capability — and pure-Go `timeout.RunWithTimeoutContext` in
`GroupByDefault` mode on both Unix and Windows — fail closed if containment
cannot be established before user code executes (`Foreground` is the explicit
opt-out). Rust `run_with_timeout` on Windows currently retains legacy
`best_effort` degradation with observable reliability until aligned in a
dedicated follow-up.

## References

- [GNU coreutils timeout manual](https://www.gnu.org/software/coreutils/manual/html_node/timeout-invocation.html)
- [Windows Job Objects](https://docs.microsoft.com/en-us/windows/win32/procthread/job-objects)
- [POSIX Process Groups](https://pubs.opengroup.org/onlinepubs/9699919799/functions/setpgid.html)
