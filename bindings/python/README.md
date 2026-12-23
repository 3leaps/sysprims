# sysprims (Python)

Cross-platform process inspection, signal dispatch and graceful shutdown
(`SignalManager`), session and process-group containment, timeout execution,
RFC 5545 recurrence (`contract: recurrence/v0`), and identity evidence/live OS
observation backed by Rust via a prebuilt `cp310-abi3` extension module.

## Installation

```bash
pip install sysprims==0.7.3
```

## Quick Start

```python
import os
import sysprims

# Inspect the current process and run a command with group-by-default timeout
info = sysprims.proc_get(os.getpid())
res = sysprims.run_with_timeout("sleep", ["10"], timeout_ms=200)
print(info["name"], res["status"])

# Policy-driven graceful shutdown manager
manager = sysprims.SignalManager(sysprims.SignalManagerPolicy(subscriptions=("int", "term")))
```

## Platform Support

Prebuilt `cp310-abi3` wheels are published for Python >= 3.10 on:

| Platform            | Wheel Tag                                      | Status               |
| ------------------- | ---------------------------------------------- | -------------------- |
| Linux x64 (glibc)   | `manylinux_2_17_x86_64.manylinux2014_x86_64`   | Supported            |
| Linux arm64 (glibc) | `manylinux_2_17_aarch64.manylinux2014_aarch64` | Supported            |
| Linux x64 (musl)    | `musllinux_1_2_x86_64`                         | Supported            |
| Linux arm64 (musl)  | `musllinux_1_2_aarch64`                        | Supported            |
| macOS arm64         | `macosx_11_0_arm64`                            | Supported            |
| Windows x64         | `win_amd64`                                    | Supported            |
| Windows arm64       | `win_arm64`                                    | Supported            |
| macOS x64 (Intel)   | `macosx_11_0_x86_64`                           | Legacy (unsupported) |

A source distribution (`sdist`) is also published on PyPI.

## Capabilities

- **Process catalog (`contract: process-catalog/v0`)**: `catalog_source`,
  `list_catalog_signals`, `resolve_signal`, `resolve_signal_number`,
  `exit_code_info`, `map_bsd_to_fulmen`, `map_fulmen_to_bsd`,
  `compare_profile_code`, `shell_presentation`, `shell_signal_exit_code`,
  `interpret_observed_exit`, `CatalogError`.
- **Process inspection, host load & trees**: `proc_get`, `process_list`,
  `host_load`, `parse_host_load_snapshot`, `listening_ports`, `list_fds`,
  `descendants`, `kill_descendants`, `guard_step`, `ancestors`, `wait_pid`.
  (The five `v0.7.0` primitives -- controlling TTY, live CWD, direct child
  PIDs, host memory pressure, and `omit_cmdline` -- are currently Rust and pure
  Go only; host memory pressure is included on macOS inside `host_load()`.)
- **Session & self introspection**: `self_getpgid`, `self_getsid`, `run_setsid`, `run_nohup`.
- **Signals & lifecycle**: `signal_send`, `signal_send_group`, `terminate`, `force_kill`,
  `kill_many`, `terminate_many`, `force_kill_many`, `SignalManager`,
  `SignalManagerReducer`, `SignalManagerPolicy`, `SignalManagerError`.
- **Timeout & containment**: `run_with_timeout`, `terminate_tree`, `spawn_in_group`,
  `spawn_contained`, `ContainedProcess`. On Windows, `spawn_contained` uses a
  creation-owned suspended Job Object (`guaranteed`, `kernel_enforced_job`) and
  fails closed on setup errors; `run_with_timeout` wraps Rust
  `sysprims_timeout::run_with_timeout`, which on Windows reports `unproven`
  when Job assignment succeeds and degrades to `best_effort` on Job failures
  (never `guaranteed`), with `tree_kill_reliability` present on timed-out
  results only.
- **Recurrence (`contract: recurrence/v0`)**: `RecurrenceRule`, `RecurrenceRefusal`,
  `RecurrenceQueryError`, `tzdb_version`, `RECURRENCE_CORPUS_DIGEST`, `RECURRENCE_CONTRACT`.
- **Identity evidence & live observation (`identity-evidence/v0`, `identity-evidence-request/v0`)**:
  `admit_report_bytes`, `admit_and_validate_report`, `compare_host_identifiers`,
  `compare_native_observations`, `collect_host_identifier`,
  `collect_process_identifier`, `observe_process`, `build_observation_report`,
  `admit_request_bytes`, `validate_request_shape`, `is_valid_fresh_value_token`,
  `compute_public_key_digest`, `compute_request_digest`,
  `build_possession_proof_transcript`, `build_identity_evidence_request`,
  `admit_identity_evidence_request`, `admit_identity_evidence_request_value`,
  `InMemoryReplayStore`, `EvidenceError`. Core evidence helpers bundle zero
  asymmetric cryptography (callers supply verifier and replay store callbacks;
  `InMemoryReplayStore` is single-process only), and observation-only
  identifiers are not secrets or authentication.

## Documentation

- [Capability Matrix and Evaluation Guide](https://github.com/3leaps/sysprims/blob/main/docs/guides/capability-matrix.md)
- [Getting Started with Identity Evidence](https://github.com/3leaps/sysprims/blob/main/docs/guides/identity-evidence-getting-started.md)
- [Recurrence rules](https://github.com/3leaps/sysprims/blob/main/docs/recurrence.md)
- [v0.7.3 Release Notes](https://github.com/3leaps/sysprims/blob/main/docs/releases/v0.7.3.md)

## License

Dual-licensed under MIT OR Apache-2.0.
