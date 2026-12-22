# sysprims (Python)

Cross-platform process inspection, signal dispatch and graceful shutdown
(`SignalManager`), session and process-group containment, timeout execution,
RFC 5545 recurrence (`contract: recurrence/v0`), and identity evidence/live OS
observation backed by Rust via a prebuilt `cp310-abi3` extension module.

## Installation

```bash
pip install sysprims==0.7.2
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
- **Process inspection & trees**: `proc_get`, `process_list`, `listening_ports`,
  `list_fds`, `descendants`, `kill_descendants`, `guard_step`, `ancestors`, `wait_pid`.
- **Session & self introspection**: `self_getpgid`, `self_getsid`, `run_setsid`, `run_nohup`.
- **Signals & lifecycle**: `signal_send`, `signal_send_group`, `terminate`, `force_kill`,
  `kill_many`, `terminate_many`, `force_kill_many`, `SignalManager`,
  `SignalManagerReducer`, `SignalManagerPolicy`, `SignalManagerError`.
- **Timeout & containment**: `run_with_timeout`, `terminate_tree`, `spawn_in_group`,
  `spawn_contained`, `ContainedProcess`.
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
  `InMemoryReplayStore`, `EvidenceError`.

## License

Dual-licensed under MIT OR Apache-2.0.
