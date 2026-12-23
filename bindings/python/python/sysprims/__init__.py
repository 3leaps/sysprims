# SPDX-License-Identifier: MIT OR Apache-2.0
"""Cross-platform process inspection, signal dispatch, containment, timeout, and RFC 5545 recurrence primitives."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import IntEnum
import json
from typing import Any, Final, Union
import weakref

from . import _sysprims as _native

__all__ = [
    "AdmittedRequest",
    "AdmittedWire",
    "CatalogError",
    "CollectedHostEvidence",
    "CollectedProcessEvidence",
    "ContainedProcess",
    "DoubleTap",
    "EVIDENCE_CORPUS_DIGEST",
    "EvidenceError",
    "GraceMs",
    "IDENTITY_EVIDENCE_CONTRACT",
    "IDENTITY_EVIDENCE_REQUEST_CONTRACT",
    "IDENTITY_EVIDENCE_REQUEST_PROFILE_ID",
    "IDENTITY_EVIDENCE_REQUEST_README_REVISION",
    "IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION",
    "IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION",
    "InMemoryReplayStore",
    "MAX_CANONICAL_BYTES",
    "MAX_FRESH_VALUE_SECONDS",
    "MAX_FUTURE_SKEW_SECONDS",
    "MAX_JSON_DEPTH",
    "MAX_REPORT_BYTES",
    "MAX_REQUEST_BYTES",
    "MAX_REQUEST_JSON_DEPTH",
    "MAX_SAFE_PID",
    "PUBLIC_KEY_DIGEST_DOMAIN",
    "ProcessHandle",
    "RECURRENCE_CONTRACT",
    "RECURRENCE_CORPUS_DIGEST",
    "RECURRENCE_REFUSAL_REASONS",
    "REQUEST_TRANSCRIPT_DOMAIN",
    "Readiness",
    "RecurrenceQueryError",
    "RecurrenceRefusal",
    "RecurrenceRule",
    "SIGALRM",
    "SIGHUP",
    "SIGINT",
    "SIGKILL",
    "SIGPIPE",
    "SIGQUIT",
    "SIGTERM",
    "SIGUSR1",
    "SIGUSR2",
    "SignalBinding",
    "SignalManager",
    "SignalManagerError",
    "SignalManagerPolicy",
    "SignalManagerReducer",
    "SysprimsError",
    "SysprimsErrorCode",
    "abi_version",
    "admit_and_validate_report",
    "admit_identity_evidence_request",
    "admit_identity_evidence_request_value",
    "admit_report_bytes",
    "admit_request_bytes",
    "ancestors",
    "build_identity_evidence_request",
    "build_observation_report",
    "build_possession_proof_transcript",
    "catalog_source",
    "collect_host_identifier",
    "collect_process_identifier",
    "compare_host_identifiers",
    "compare_native_observations",
    "compare_profile_code",
    "compute_public_key_digest",
    "compute_request_digest",
    "descendants",
    "exit_code_info",
    "force_kill",
    "force_kill_group",
    "force_kill_many",
    "guard_step",
    "host_load",
    "interpret_observed_exit",
    "is_valid_fresh_value_token",
    "kill_by_name",
    "kill_descendants",
    "kill_group_by_name",
    "kill_many",
    "list_catalog_signals",
    "list_fds",
    "listening_ports",
    "map_bsd_to_fulmen",
    "map_fulmen_to_bsd",
    "match_signal_names",
    "observe_process",
    "open_process_handle",
    "open_process_handle_verified",
    "parse_host_load_snapshot",
    "platform",
    "proc_get",
    "process_list",
    "resolve_signal",
    "resolve_signal_name",
    "resolve_signal_number",
    "run_nohup",
    "run_setsid",
    "run_with_timeout",
    "self_getpgid",
    "self_getsid",
    "shell_presentation",
    "shell_signal_exit_code",
    "signal_send",
    "signal_send_group",
    "spawn_contained",
    "spawn_in_group",
    "terminate",
    "terminate_group",
    "terminate_many",
    "terminate_tree",
    "tzdb_version",
    "validate_pgid",
    "validate_pid",
    "validate_request_shape",
    "wait_pid",
]

__version__: Final[str] = _native.VERSION

RECURRENCE_CONTRACT: Final[str] = _native.RECURRENCE_CONTRACT
RECURRENCE_CORPUS_DIGEST: Final[str] = _native.RECURRENCE_CORPUS_DIGEST
RECURRENCE_REFUSAL_REASONS: Final[tuple[str, ...]] = (
    "invalid_rule",
    "invalid_text",
    "unsupported_part",
    "invalid_tzid",
    "invalid_date",
    "dtstart_not_synchronized",
)

SIGHUP: Final[int] = _native.SIGHUP
SIGINT: Final[int] = _native.SIGINT
SIGQUIT: Final[int] = _native.SIGQUIT
SIGKILL: Final[int] = _native.SIGKILL
SIGPIPE: Final[int] = _native.SIGPIPE
SIGALRM: Final[int] = _native.SIGALRM
SIGTERM: Final[int] = _native.SIGTERM
SIGUSR1: Final[int] = _native.SIGUSR1
SIGUSR2: Final[int] = _native.SIGUSR2

_U32_MAX: Final[int] = 0xFFFF_FFFF
_MAX_SAFE_PID: Final[int] = 0x7FFF_FFFF
MAX_SAFE_PID: Final[int] = _MAX_SAFE_PID
_MAX_DURATION_MS: Final[int] = 86_400_000

_BATCH_KILL_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/signal/v1.0.0/batch-kill-result.schema.json"
)
_RUN_SETSID_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/session/v1.0.0/run-setsid-config.schema.json"
)
_RUN_NOHUP_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/session/v1.0.0/run-nohup-config.schema.json"
)
_SPAWN_IN_GROUP_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/process/v1.0.0/spawn-in-group-config.schema.json"
)
_TERMINATE_TREE_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/process/v1.0.0/terminate-tree-config.schema.json"
)
_CONTAINMENT_SPAWN_SCHEMA_ID: Final[str] = (
    "https://schemas.3leaps.dev/sysprims/timeout/v1.0.0/containment-spawn-config.schema.json"
)

BytesInput = Union[bytes, bytearray, memoryview, str]


class SysprimsErrorCode(IntEnum):
    """Error codes shared across sysprims language bindings."""

    OK = 0
    INVALID_ARGUMENT = 1
    SPAWN_FAILED = 2
    TIMEOUT = 3
    PERMISSION_DENIED = 4
    NOT_FOUND = 5
    NOT_SUPPORTED = 6
    GROUP_CREATION_FAILED = 7
    SYSTEM = 8
    RESOURCE_UNAVAILABLE = 9
    INTERNAL = 99


class SysprimsError(RuntimeError):
    """Structured error raised by sysprims process, signal, session, and timeout APIs."""

    def __init__(self, code: SysprimsErrorCode | int, message: str) -> None:
        try:
            resolved = SysprimsErrorCode(int(code))
        except ValueError:
            resolved = SysprimsErrorCode.INTERNAL
        super().__init__(f"[{resolved.name}] {message}")
        self.code: SysprimsErrorCode = resolved
        self.message: str = message


class RecurrenceRefusal(ValueError):
    """Refusal raised when an RFC 5545 recurrence rule or JSON document is invalid."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason: str = reason
        self.detail: str = detail


class RecurrenceQueryError(RuntimeError):
    """Error raised when a recurrence expansion query fails (`reversed_range` or `search_limit_exceeded`)."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind: str = kind
        self.message: str = message


class CatalogError(ValueError):
    """Lookup failure from the process catalog.

    `code` is the contract error spelling (`unknown_signal`,
    `unknown_signal_number`, `unsupported_platform_numbering`,
    `unknown_platform`, `unknown_exit_code`) or a binding-local argument code
    (`unknown_profile`, `unknown_observed_kind`). The message starts with the
    code.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code: str = code
        self.detail: str = detail


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be an int, not {type(value).__name__}",
        )
    return value


def _require_pid(value: Any, name: str = "pid") -> int:
    iv = _require_int(value, name)
    if iv < 1 or iv > _MAX_SAFE_PID:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be between 1 and {_MAX_SAFE_PID}",
        )
    return iv


def validate_pid(pid: int) -> None:
    """Validate that pid is a safe single-process target (1 <= pid <= MAX_SAFE_PID)."""
    _require_pid(pid, "pid")


def validate_pgid(pgid: int) -> None:
    """Validate that pgid is a safe process-group target (1 <= pgid <= MAX_SAFE_PID)."""
    _require_pid(pgid, "pgid")


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be a bool, not {type(value).__name__}",
        )
    return value


def _require_argv(argv: Sequence[str]) -> list[str]:
    if isinstance(argv, (str, bytes, bytearray)) or not isinstance(argv, Sequence):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            "argv must be a non-empty sequence of strings",
        )
    items = list(argv)
    if not items:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "argv must not be empty"
        )
    for idx, entry in enumerate(items):
        if not isinstance(entry, str) or not entry:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"argv[{idx}] must be a non-empty string",
            )
    return items


def _require_env(env: Mapping[str, str] | None) -> dict[str, str] | None:
    if env is None:
        return None
    if not isinstance(env, Mapping):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            "env must be a mapping of string keys to string values",
        )
    out: dict[str, str] = {}
    for k, v in env.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                "env keys and values must be strings",
            )
        out[k] = v
    return out


def _bytes_input(data: BytesInput, label: str = "input") -> bytes:
    if isinstance(data, str):
        return data.encode("utf-8")
    try:
        view = memoryview(data)
    except TypeError:
        raise TypeError(
            f"{label} must be bytes-like or str, not {type(data).__name__}"
        ) from None
    with view:
        return view.tobytes()


def _serialize_json_mapping(mapping: Mapping[str, Any] | None, label: str) -> str:
    if mapping is None:
        return ""
    if not isinstance(mapping, Mapping):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{label} must be a mapping",
        )
    if not mapping:
        return ""
    try:
        return json.dumps(dict(mapping), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"invalid {label}: {exc}",
        ) from None


def _process_options_json(include_env: bool, include_threads: bool) -> str:
    _require_bool(include_env, "include_env")
    _require_bool(include_threads, "include_threads")
    if not include_env and not include_threads:
        return ""
    wire: dict[str, bool] = {}
    if include_env:
        wire["include_env"] = True
    if include_threads:
        wire["include_threads"] = True
    return json.dumps(wire)


def _call_json(fn: Any, *args: Any) -> dict[str, Any]:
    try:
        payload = fn(*args)
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None
    result: dict[str, Any] = json.loads(payload)
    return result


def _call_void(fn: Any, *args: Any) -> None:
    try:
        fn(*args)
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None


def _call_u32(fn: Any, *args: Any) -> int:
    try:
        value: int = fn(*args)
        return value
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None


def abi_version() -> int:
    """Return the sysprims native ABI version."""
    return int(_native.abi_version())


def platform() -> str:
    """Return the canonical sysprims platform identifier (`linux`, `macos`, `windows`)."""
    return str(_native.platform())


# =============================================================================
# Process Inspection & Guard
# =============================================================================


def proc_get(
    pid: int,
    *,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]:
    """Inspect a single process by PID."""
    checked_pid = _require_pid(pid, "pid")
    opts_json = _process_options_json(include_env, include_threads)
    return _call_json(_native.proc_get, checked_pid, opts_json)


def host_load() -> dict[str, Any]:
    """Return a read-only host CPU, memory, pressure, and caller cgroup v2 snapshot (`host-load-snapshot/v1`).

    64-bit byte counts and cumulative microsecond counters are encoded as
    canonical unsigned decimal strings on the wire (`"0"`..`"18446744073709551615"`,
    or `"max"` for unbounded cgroup v2 limits).
    """
    return _call_json(_native.proc_host_load)


def parse_host_load_snapshot(raw_json: str) -> dict[str, Any]:
    """Validate and round-trip a `host-load-snapshot/v1` JSON document."""
    checked = _require_str(raw_json, "raw_json")
    return _call_json(_native.proc_parse_host_load_snapshot, checked)


def process_list(
    filter: Mapping[str, Any] | None = None,
    *,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]:
    """Return a filtered snapshot of running processes."""
    filter_json = _serialize_json_mapping(filter, "filter")
    opts_json = _process_options_json(include_env, include_threads)
    return _call_json(_native.proc_list, filter_json, opts_json)


def listening_ports(filter: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return listening TCP/UDP socket port bindings."""
    filter_json = _serialize_json_mapping(filter, "filter")
    return _call_json(_native.proc_listening_ports, filter_json)


def list_fds(pid: int, filter: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return open file descriptors for `pid` (Unix/macOS/Linux where supported)."""
    checked_pid = _require_pid(pid, "pid")
    filter_json = _serialize_json_mapping(filter, "filter")
    return _call_json(_native.proc_list_fds, checked_pid, filter_json)


def wait_pid(pid: int, timeout_ms: int) -> dict[str, Any]:
    """Wait up to `timeout_ms` milliseconds for `pid` to exit."""
    checked_pid = _require_pid(pid, "pid")
    checked_timeout = _require_int(timeout_ms, "timeout_ms")
    if checked_timeout < 0 or checked_timeout > _U32_MAX:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"timeout_ms must be between 0 and {_U32_MAX}",
        )
    return _call_json(_native.proc_wait_pid, checked_pid, checked_timeout)


def _descendants_config_json(
    filter: Mapping[str, Any] | None,
    cpu_mode: str | None,
    sample_duration_ms: int | None,
    cascade: bool = False,
) -> str:
    wire: dict[str, Any] = {}
    if filter is not None:
        if not isinstance(filter, Mapping):
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT, "filter must be a mapping"
            )
        wire.update(filter)
    if cpu_mode is not None:
        if cpu_mode not in ("lifetime", "monitor"):
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"invalid cpu_mode: {cpu_mode!r}",
            )
        wire["cpu_mode"] = cpu_mode
    if sample_duration_ms is not None:
        dur = _require_int(sample_duration_ms, "sample_duration_ms")
        if dur < 0 or dur > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"sample_duration_ms must be between 0 and {_MAX_DURATION_MS}",
            )
        wire["sample_duration_ms"] = dur
    _require_bool(cascade, "cascade")
    if cascade:
        wire["cascade"] = True
    return json.dumps(wire, allow_nan=False) if wire else ""


def descendants(
    root_pid: int,
    *,
    max_levels: int | None = None,
    filter: Mapping[str, Any] | None = None,
    cpu_mode: str | None = None,
    sample_duration_ms: int | None = None,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]:
    """Traverse descendant processes below `root_pid`."""
    checked_root = _require_pid(root_pid, "root_pid")
    levels = _U32_MAX if max_levels is None else _require_int(max_levels, "max_levels")
    if levels < 0 or levels > _U32_MAX:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"max_levels must be between 0 and {_U32_MAX}",
        )
    cfg_json = _descendants_config_json(filter, cpu_mode, sample_duration_ms, False)
    opts_json = _process_options_json(include_env, include_threads)
    return _call_json(
        _native.proc_descendants, checked_root, levels, cfg_json, opts_json
    )


def kill_descendants(
    root_pid: int,
    *,
    signal: int = SIGTERM,
    max_levels: int | None = None,
    filter: Mapping[str, Any] | None = None,
    cpu_mode: str | None = None,
    sample_duration_ms: int | None = None,
    cascade: bool = False,
) -> dict[str, Any]:
    """Send `signal` to matched descendants of `root_pid` (excluding self, parent, and PID 1)."""
    checked_root = _require_pid(root_pid, "root_pid")
    checked_sig = _require_int(signal, "signal")
    levels = _U32_MAX if max_levels is None else _require_int(max_levels, "max_levels")
    if levels < 0 or levels > _U32_MAX:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"max_levels must be between 0 and {_U32_MAX}",
        )
    cfg_json = _descendants_config_json(filter, cpu_mode, sample_duration_ms, cascade)
    return _call_json(
        _native.proc_kill_descendants, checked_root, levels, checked_sig, cfg_json
    )


def guard_step(config: Mapping[str, Any]) -> dict[str, Any]:
    """Run one single-shot descendant guard evaluation/remediation step."""
    if not isinstance(config, Mapping) or not config:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            "guard config must be a non-empty mapping",
        )
    cfg_json = _serialize_json_mapping(config, "guard config")
    return _call_json(_native.proc_guard_step, cfg_json)


def ancestors(
    pid: int,
    *,
    max_depth: int = 64,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]:
    """Walk the parent chain starting at `pid` up to `max_depth` ancestors."""
    checked_pid = _require_pid(pid, "pid")
    depth = _require_int(max_depth, "max_depth")
    if depth < 0 or depth > _U32_MAX:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"max_depth must be between 0 and {_U32_MAX}",
        )
    opts_json = _process_options_json(include_env, include_threads)
    return _call_json(_native.proc_ancestors, checked_pid, depth, opts_json)


# =============================================================================
# Self Introspection & Signals
# =============================================================================


def self_getpgid() -> int:
    """Return the calling process's process group ID (Unix only)."""
    return _call_u32(_native.self_getpgid)


def self_getsid() -> int:
    """Return the calling process's session ID (Unix only)."""
    return _call_u32(_native.self_getsid)


def signal_send(pid: int, signal: int) -> None:
    """Send `signal` to `pid`."""
    checked_pid = _require_pid(pid, "pid")
    checked_sig = _require_int(signal, "signal")
    _call_void(_native.signal_send, checked_pid, checked_sig)


def signal_send_group(pgid: int, signal: int) -> None:
    """Send `signal` to process group `pgid` (Unix only)."""
    checked_pgid = _require_pid(pgid, "pgid")
    checked_sig = _require_int(signal, "signal")
    _call_void(_native.signal_send_group, checked_pgid, checked_sig)


def terminate(pid: int) -> None:
    """Terminate `pid` gracefully (`SIGTERM` on Unix, `TerminateProcess` on Windows)."""
    checked_pid = _require_pid(pid, "pid")
    _call_void(_native.terminate, checked_pid)


def force_kill(pid: int) -> None:
    """Forcefully kill `pid` (`SIGKILL` on Unix, `TerminateProcess` on Windows)."""
    checked_pid = _require_pid(pid, "pid")
    _call_void(_native.force_kill, checked_pid)


def _validate_pid_list(pids: Sequence[int]) -> list[int]:
    if isinstance(pids, (str, bytes, bytearray)) or not isinstance(pids, Sequence):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            "pids must be a non-empty sequence of PIDs",
        )
    items = [_require_pid(p, f"pids[{idx}]") for idx, p in enumerate(pids)]
    if not items:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "pids must not be empty"
        )
    return items


def kill_many(pids: Sequence[int], signal: int) -> dict[str, Any]:
    """Send `signal` to multiple PIDs, collecting per-PID successes and failures."""
    checked_pids = _validate_pid_list(pids)
    checked_sig = _require_int(signal, "signal")
    return _call_json(_native.signal_kill_many, checked_pids, checked_sig)


def terminate_many(pids: Sequence[int]) -> dict[str, Any]:
    """Terminate multiple PIDs gracefully across Unix and Windows."""
    checked_pids = _validate_pid_list(pids)
    succeeded: list[int] = []
    failed: list[dict[str, Any]] = []
    for pid in checked_pids:
        try:
            terminate(pid)
            succeeded.append(pid)
        except SysprimsError as exc:
            failed.append({"pid": pid, "error": exc.message})
    return {
        "schema_id": _BATCH_KILL_SCHEMA_ID,
        "succeeded": succeeded,
        "failed": failed,
    }


def force_kill_many(pids: Sequence[int]) -> dict[str, Any]:
    """Forcefully kill multiple PIDs across Unix and Windows."""
    checked_pids = _validate_pid_list(pids)
    succeeded: list[int] = []
    failed: list[dict[str, Any]] = []
    for pid in checked_pids:
        try:
            force_kill(pid)
            succeeded.append(pid)
        except SysprimsError as exc:
            failed.append({"pid": pid, "error": exc.message})
    return {
        "schema_id": _BATCH_KILL_SCHEMA_ID,
        "succeeded": succeeded,
        "failed": failed,
    }


def terminate_group(pgid: int) -> None:
    """Send `SIGTERM` to process group `pgid` (Unix only)."""
    signal_send_group(pgid, SIGTERM)


def force_kill_group(pgid: int) -> None:
    """Send `SIGKILL` to process group `pgid` (Unix only)."""
    signal_send_group(pgid, SIGKILL)


def resolve_signal_name(signal_name: str) -> int:
    """Resolve a signal number by canonical name (`SIGTERM`), short name (`TERM`), or short ID (`term`)."""
    if not isinstance(signal_name, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"signal_name must be a str, not {type(signal_name).__name__}",
        )
    try:
        return int(_native.resolve_signal_name(signal_name))
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None


def match_signal_names(pattern: str) -> list[str]:
    """Return canonical signal names matching a simple `*`/`?` glob pattern."""
    if not isinstance(pattern, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"pattern must be a str, not {type(pattern).__name__}",
        )
    return [str(item) for item in _native.match_signal_names(pattern)]


def kill_by_name(pid: int, signal_name: str) -> None:
    """Resolve `signal_name` and send it to `pid`."""
    checked_pid = _require_pid(pid, "pid")
    if not isinstance(signal_name, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"signal_name must be a str, not {type(signal_name).__name__}",
        )
    _call_void(_native.kill_by_name, checked_pid, signal_name)


def kill_group_by_name(pgid: int, signal_name: str) -> None:
    """Resolve `signal_name` and send it to process group `pgid` (Unix only)."""
    checked_pgid = _require_pid(pgid, "pgid")
    if not isinstance(signal_name, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"signal_name must be a str, not {type(signal_name).__name__}",
        )
    _call_void(_native.kill_group_by_name, checked_pgid, signal_name)


# ---------------------------------------------------------------------------
# Process catalog: pure lookups over the pinned crucible process-catalog/v0
# tables. No process control, I/O, or handler installation.
# ---------------------------------------------------------------------------


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be a str, not {type(value).__name__}",
        )
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be encodable as UTF-8 (lone surrogates are refused)",
        ) from None
    return value


def _require_i32(value: Any, name: str) -> int:
    iv = _require_int(value, name)
    if iv < -0x8000_0000 or iv > 0x7FFF_FFFF:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"{name} must be a 32-bit signed integer",
        )
    return iv


def _call_catalog(fn: Any, *args: Any) -> Any:
    try:
        payload = fn(*args)
    except _native.RawCatalogError as exc:
        raise CatalogError(*exc.args) from None
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None
    return json.loads(payload)


def catalog_source() -> dict[str, Any]:
    """Provenance of the catalog tables: `{repository, ref, commit, contract, contract_version, manifest_digest}`."""
    result: dict[str, Any] = json.loads(_native.catalog_source())
    return result


def list_catalog_signals() -> list[dict[str, Any]]:
    """All catalog signal records, in contract (id) order."""
    result: list[dict[str, Any]] = json.loads(_native.catalog_signals())
    return result


def shell_presentation() -> dict[str, Any]:
    """The `128 + N` shell presentation convention: `{offset, lossy, semantics, description}`."""
    result: dict[str, Any] = json.loads(_native.catalog_shell_presentation())
    return result


def resolve_signal(query: str) -> dict[str, Any]:
    """Resolve a signal name, alias, or id (ASCII case-insensitive, trimmed) to its full record.

    Raises `CatalogError` (`unknown_signal`) when nothing matches.
    """
    checked = _require_str(query, "query")
    result: dict[str, Any] = _call_catalog(_native.catalog_resolve_signal, checked)
    return result


def resolve_signal_number(platform: str, number: int) -> dict[str, Any]:
    """Resolve a native signal number on an explicit platform to its full record.

    Raises `CatalogError` with `unknown_platform`, `unsupported_platform_numbering`
    (windows), or `unknown_signal_number`.
    """
    checked_platform = _require_str(platform, "platform")
    checked_number = _require_i32(number, "number")
    result: dict[str, Any] = _call_catalog(
        _native.catalog_resolve_signal_number, checked_platform, checked_number
    )
    return result


def exit_code_info(code_or_name: int | str) -> dict[str, Any]:
    """Fulmen exit-code row for a numeric code or an exact name or alias.

    Returns `{code, name, category, aliases, description, signal_id}`; raises
    `CatalogError` (`unknown_exit_code`) when nothing matches.
    """
    if isinstance(code_or_name, str):
        name = _require_str(code_or_name, "code_or_name")
        result: dict[str, Any] = _call_catalog(_native.catalog_exit_code_by_name, name)
        return result
    checked = _require_i32(code_or_name, "code_or_name")
    result = _call_catalog(_native.catalog_exit_code, checked)
    return result


def map_bsd_to_fulmen(code: int) -> dict[str, Any] | None:
    """Map a BSD `sysexits` code to Fulmen: `{code, name, quality, invertible}`, or `None` when unmapped."""
    checked = _require_i32(code, "code")
    result: dict[str, Any] | None = _call_catalog(
        _native.catalog_map_bsd_to_fulmen, checked
    )
    return result


def map_fulmen_to_bsd(code: int) -> dict[str, Any] | None:
    """Map a Fulmen code to BSD `sysexits`: `{code, name, quality, invertible}`, or `None` when unmapped."""
    checked = _require_i32(code, "code")
    result: dict[str, Any] | None = _call_catalog(
        _native.catalog_map_fulmen_to_bsd, checked
    )
    return result


def compare_profile_code(
    code: int, left_profile: str, right_profile: str
) -> dict[str, Any]:
    """Compare one numeric code across the `fulmen` and `bsd-sysexits` profiles.

    Returns `{equivalent, left_name, right_name}`; a shared number is never a
    shared meaning. Raises `CatalogError` (`unknown_profile`) for other profiles.
    """
    checked = _require_i32(code, "code")
    left = _require_str(left_profile, "left_profile")
    right = _require_str(right_profile, "right_profile")
    result: dict[str, Any] = _call_catalog(
        _native.catalog_compare_profile_code, checked, left, right
    )
    return result


def shell_signal_exit_code(signal_id: str, platform: str) -> int:
    """The `128 + N` shell presentation code for a signal id on a Unix platform.

    Raises `CatalogError` with `unknown_platform`, `unsupported_platform_numbering`
    (windows), or `unknown_signal`.
    """
    checked_id = _require_str(signal_id, "signal_id")
    checked_platform = _require_str(platform, "platform")
    return int(
        _call_catalog(
            _native.catalog_shell_signal_exit_code, checked_id, checked_platform
        )
    )


def interpret_observed_exit(kind: str, value: int, platform: str) -> dict[str, Any]:
    """Interpret an observed termination (`kind` is `exited` or `signaled`) without over-claiming.

    Returns `{proves_signal_termination, candidate_shell_presentation_signal,
    terminating_signal}` with signal ids or `None`. An exit code in the
    `128 + N` range yields only a candidate; it never proves signal termination.
    Raises `CatalogError` with `unknown_platform` first, then
    `unknown_observed_kind`.
    """
    checked_kind = _require_str(kind, "kind")
    checked_value = _require_i32(value, "value")
    checked_platform = _require_str(platform, "platform")
    result: dict[str, Any] = _call_catalog(
        _native.catalog_interpret_observed_exit,
        checked_kind,
        checked_value,
        checked_platform,
    )
    return result


class SignalBinding:
    """Signal binding strength constants for `ProcessHandle` (`bound` or `checked_numeric`)."""

    BOUND: Final[str] = "bound"
    CHECKED_NUMERIC: Final[str] = "checked_numeric"


class ProcessHandle:
    """Signal and exit-watch handle bound to a verified process incarnation.

    Supports `with open_process_handle(pid) as h:` context management; exiting
    the `with` block closes the underlying OS handle without terminating the
    target process.
    """

    __slots__ = ("_raw",)

    def __init__(self, _raw: Any, *, _internal: bool = False) -> None:
        if not _internal:
            raise TypeError(
                "ProcessHandle must be created via open_process_handle() or open_process_handle_verified()"
            )
        self._raw = _raw

    @property
    def pid(self) -> int:
        """Numeric PID (`1..=MAX_SAFE_PID`) verified at handle creation."""
        return int(self._raw.pid())

    @property
    def start_identity(self) -> str:
        """Canonical native start-identity string captured at handle creation."""
        return str(self._raw.start_identity())

    @property
    def binding(self) -> str:
        """Binding strength (`'bound'` or `'checked_numeric'`)."""
        return str(self._raw.binding())

    @property
    def closed(self) -> bool:
        """Whether `close()` has been called on this handle."""
        return bool(self._raw.closed())

    def exited(self) -> bool:
        """Check whether whole-process exit has been observed (latched once True)."""
        try:
            return bool(self._raw.exited())
        except _native.RawSysprimsError as exc:
            raise SysprimsError(*exc.args) from None

    def signal(self, sig: int) -> str:
        """Deliver `sig` to the bound process, returning the binding strength (`'bound'` or `'checked_numeric'`)."""
        checked_sig = _require_int(sig, "signal")
        try:
            return str(self._raw.signal(checked_sig))
        except _native.RawSysprimsError as exc:
            raise SysprimsError(*exc.args) from None

    def signal_by_name(self, signal_name: str) -> str:
        """Resolve `signal_name` and deliver it to the bound process."""
        if not isinstance(signal_name, str):
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"signal_name must be a str, not {type(signal_name).__name__}",
            )
        try:
            return str(self._raw.signal_by_name(signal_name))
        except _native.RawSysprimsError as exc:
            raise SysprimsError(*exc.args) from None

    def terminate(self) -> str:
        """Deliver `SIGTERM` to the bound process."""
        try:
            return str(self._raw.terminate())
        except _native.RawSysprimsError as exc:
            raise SysprimsError(*exc.args) from None

    def force_kill(self) -> str:
        """Deliver `SIGKILL` to the bound process."""
        try:
            return str(self._raw.force_kill())
        except _native.RawSysprimsError as exc:
            raise SysprimsError(*exc.args) from None

    def close(self) -> None:
        """Release the underlying OS descriptor/handle early (idempotent)."""
        self._raw.close()

    def __enter__(self) -> ProcessHandle:
        if self.closed:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                "process handle is closed",
            )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return (
            f"<ProcessHandle pid={self.pid} start_identity={self.start_identity!r} "
            f"binding={self.binding!r} {state}>"
        )

    def __copy__(self) -> ProcessHandle:
        raise TypeError("ProcessHandle cannot be copied")

    def __deepcopy__(self, memo: Any) -> ProcessHandle:
        raise TypeError("ProcessHandle cannot be deep-copied")

    def __reduce__(self) -> Any:
        raise TypeError("ProcessHandle cannot be pickled")


def open_process_handle(
    pid: int,
    *,
    expected_start_identity: str | None = None,
) -> ProcessHandle:
    """Open a `ProcessHandle` bound to the verified process incarnation at `pid`."""
    checked_pid = _require_pid(pid, "pid")
    if expected_start_identity is not None and not isinstance(
        expected_start_identity, str
    ):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"expected_start_identity must be a str, not {type(expected_start_identity).__name__}",
        )
    try:
        raw = _native.RawProcessHandle.open(checked_pid, expected_start_identity)
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None
    return ProcessHandle(raw, _internal=True)


def open_process_handle_verified(
    pid: int,
    expected_start_identity: str,
) -> ProcessHandle:
    """Open a `ProcessHandle` for `pid`, requiring its native start-identity to match `expected_start_identity`."""
    if not isinstance(expected_start_identity, str):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"expected_start_identity must be a str, not {type(expected_start_identity).__name__}",
        )
    return open_process_handle(pid, expected_start_identity=expected_start_identity)


# =============================================================================
# Terminate Tree & Timeout Execution
# =============================================================================


def terminate_tree(pid: int, config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Terminate a process with escalation (`signal` -> wait -> `kill_signal`)."""
    checked_pid = _require_pid(pid, "pid")
    if config is None:
        return _call_json(_native.terminate_tree, checked_pid, "")
    if not isinstance(config, Mapping):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "config must be a mapping"
        )
    wire = {
        "schema_id": config.get("schema_id", _TERMINATE_TREE_SCHEMA_ID),
        **dict(config),
    }
    return _call_json(
        _native.terminate_tree, checked_pid, _serialize_json_mapping(wire, "config")
    )


def run_with_timeout(
    command: str,
    args: Sequence[str] = (),
    *,
    timeout_ms: int,
    kill_after_ms: int | None = None,
    signal: int | None = None,
    grouping: str = "group_by_default",
    preserve_status: bool = False,
) -> dict[str, Any]:
    """Execute `command` with `args` under `timeout_ms`, escalating if needed."""
    if not isinstance(command, str) or not command:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "command must be a non-empty string"
        )
    if isinstance(args, (str, bytes, bytearray)) or not isinstance(args, Sequence):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "args must be a sequence of strings"
        )
    arg_list: list[str] = []
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT, f"args[{idx}] must be a string"
            )
        arg_list.append(item)
    checked_timeout = _require_int(timeout_ms, "timeout_ms")
    if checked_timeout < 0 or checked_timeout > _MAX_DURATION_MS:
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"timeout_ms must be between 0 and {_MAX_DURATION_MS}",
        )
    if grouping not in ("group_by_default", "foreground"):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            f"grouping must be 'group_by_default' or 'foreground', got {grouping!r}",
        )
    _require_bool(preserve_status, "preserve_status")
    wire: dict[str, Any] = {
        "command": command,
        "args": arg_list,
        "timeout_ms": checked_timeout,
        "grouping": grouping,
        "preserve_status": preserve_status,
    }
    if kill_after_ms is not None:
        ka = _require_int(kill_after_ms, "kill_after_ms")
        if ka < 0 or ka > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"kill_after_ms must be between 0 and {_MAX_DURATION_MS}",
            )
        wire["kill_after_ms"] = ka
    if signal is not None:
        wire["signal"] = _require_int(signal, "signal")
    return _call_json(_native.run_with_timeout, json.dumps(wire, allow_nan=False))


# =============================================================================
# Session Spawn, Group Spawn & Containment
# =============================================================================


def run_setsid(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    wait: bool = False,
    schema_id: str | None = None,
) -> dict[str, Any]:
    """Spawn `argv` in a detached session (`setsid` on Unix, detached console/group on Windows)."""
    if schema_id is not None and (not isinstance(schema_id, str) or not schema_id):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "schema_id must be a non-empty string"
        )
    checked_argv = _require_argv(argv)
    checked_env = _require_env(env)
    _require_bool(wait, "wait")
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "cwd must be a non-empty string"
        )
    wire: dict[str, Any] = {
        "schema_id": schema_id if schema_id is not None else _RUN_SETSID_SCHEMA_ID,
        "argv": checked_argv,
        "wait": wait,
    }
    if cwd is not None:
        wire["cwd"] = cwd
    if checked_env is not None:
        wire["env"] = checked_env
    return _call_json(_native.run_setsid, json.dumps(wire, allow_nan=False))


def run_nohup(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    wait: bool = False,
    output_file: str | None = None,
    schema_id: str | None = None,
) -> dict[str, Any]:
    """Spawn `argv` with `SIGHUP` ignored in the inherited session (Unix only)."""
    if schema_id is not None and (not isinstance(schema_id, str) or not schema_id):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "schema_id must be a non-empty string"
        )
    checked_argv = _require_argv(argv)
    checked_env = _require_env(env)
    _require_bool(wait, "wait")
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "cwd must be a non-empty string"
        )
    if output_file is not None and (
        not isinstance(output_file, str) or not output_file
    ):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT,
            "output_file must be a non-empty string",
        )
    wire: dict[str, Any] = {
        "schema_id": schema_id if schema_id is not None else _RUN_NOHUP_SCHEMA_ID,
        "argv": checked_argv,
        "wait": wait,
    }
    if cwd is not None:
        wire["cwd"] = cwd
    if checked_env is not None:
        wire["env"] = checked_env
    if output_file is not None:
        wire["output_file"] = output_file
    return _call_json(_native.run_nohup, json.dumps(wire, allow_nan=False))


def spawn_in_group(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    schema_id: str | None = None,
) -> dict[str, Any]:
    """Spawn `argv` in a new process group or Windows Job Object."""
    if schema_id is not None and (not isinstance(schema_id, str) or not schema_id):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "schema_id must be a non-empty string"
        )
    checked_argv = _require_argv(argv)
    checked_env = _require_env(env)
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "cwd must be a non-empty string"
        )
    wire: dict[str, Any] = {
        "schema_id": schema_id if schema_id is not None else _SPAWN_IN_GROUP_SCHEMA_ID,
        "argv": checked_argv,
    }
    if cwd is not None:
        wire["cwd"] = cwd
    if checked_env is not None:
        wire["env"] = checked_env
    return _call_json(_native.spawn_in_group, json.dumps(wire, allow_nan=False))


def _close_token_quietly(token: int) -> None:
    try:
        _native.containment_close(token)
    except Exception:
        pass


class ContainedProcess:
    """Opaque handle to a native-owned contained process (`spawn_contained`).

    Supports `with spawn_contained(...) as proc:` context management; exiting the
    `with` block closes the handle (terminating and reaping the contained group
    or Job Object if still active).
    """

    __slots__ = ("_finalizer", "_token", "__weakref__")

    def __init__(self, _token: int, *, _internal: bool = False) -> None:
        if not _internal:
            raise TypeError("ContainedProcess must be created via spawn_contained()")
        self._token: int | None = _token
        self._finalizer = weakref.finalize(self, _close_token_quietly, _token)

    def _require_token(self) -> int:
        if self._token is None:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                "containment handle is stale or closed",
            )
        return self._token

    @property
    def closed(self) -> bool:
        """Whether `close()` has completed on this handle."""
        return self._token is None

    def identity(self) -> dict[str, Any]:
        """Return the active or inert containment snapshot without polling child exit."""
        return _call_json(_native.containment_identity, self._require_token())

    def poll(self) -> dict[str, Any]:
        """Poll the contained leader process without blocking."""
        return _call_json(_native.containment_poll, self._require_token())

    def wait(self, timeout_ms: int | None = None) -> dict[str, Any]:
        """Wait for the contained leader process to finish (`None` waits without timeout)."""
        token = self._require_token()
        if timeout_ms is None:
            return _call_json(_native.containment_wait, token, None)
        checked = _require_int(timeout_ms, "timeout_ms")
        if checked < 0 or checked > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"timeout_ms must be between 0 and {_MAX_DURATION_MS}",
            )
        return _call_json(_native.containment_wait, token, checked)

    def terminate(self) -> dict[str, Any]:
        """Terminate the contained group or Job Object with configured escalation."""
        return _call_json(_native.containment_terminate, self._require_token())

    def close(self) -> None:
        """Release the native containment slot (idempotent; terminates if still running)."""
        token = self._token
        if token is None:
            return
        _call_void(_native.containment_close, token)
        self._token = None
        self._finalizer.detach()

    def __enter__(self) -> ContainedProcess:
        self._require_token()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def __repr__(self) -> str:
        state = "closed" if self._token is None else "open"
        return f"<ContainedProcess {state}>"

    def __copy__(self) -> ContainedProcess:
        raise TypeError("ContainedProcess cannot be copied")

    def __deepcopy__(self, memo: Any) -> ContainedProcess:
        raise TypeError("ContainedProcess cannot be deep-copied")

    def __reduce__(self) -> Any:
        raise TypeError("ContainedProcess cannot be pickled")


def spawn_contained(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    execution_timeout_ms: int | None = None,
    grace_timeout_ms: int | None = None,
    kill_timeout_ms: int | None = None,
    signal: int | None = None,
    kill_signal: int | None = None,
) -> ContainedProcess:
    """Spawn `argv` inside an owned containment boundary and return a `ContainedProcess`."""
    checked_argv = _require_argv(argv)
    checked_env = _require_env(env)
    if cwd is not None and (not isinstance(cwd, str) or not cwd):
        raise SysprimsError(
            SysprimsErrorCode.INVALID_ARGUMENT, "cwd must be a non-empty string"
        )
    wire: dict[str, Any] = {
        "schema_id": _CONTAINMENT_SPAWN_SCHEMA_ID,
        "argv": checked_argv,
    }
    if cwd is not None:
        wire["cwd"] = cwd
    if checked_env is not None:
        wire["env"] = checked_env
    if execution_timeout_ms is not None:
        et = _require_int(execution_timeout_ms, "execution_timeout_ms")
        if et < 1 or et > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"execution_timeout_ms must be between 1 and {_MAX_DURATION_MS}",
            )
        wire["execution_timeout_ms"] = et
    if grace_timeout_ms is not None:
        gt = _require_int(grace_timeout_ms, "grace_timeout_ms")
        if gt < 0 or gt > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"grace_timeout_ms must be between 0 and {_MAX_DURATION_MS}",
            )
        wire["grace_timeout_ms"] = gt
    if kill_timeout_ms is not None:
        kt = _require_int(kill_timeout_ms, "kill_timeout_ms")
        if kt < 0 or kt > _MAX_DURATION_MS:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                f"kill_timeout_ms must be between 0 and {_MAX_DURATION_MS}",
            )
        wire["kill_timeout_ms"] = kt
    if signal is not None:
        sig = _require_int(signal, "signal")
        if sig == 0:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                "signal 0 is not a valid termination policy",
            )
        wire["signal"] = sig
    if kill_signal is not None:
        ksig = _require_int(kill_signal, "kill_signal")
        if ksig == 0:
            raise SysprimsError(
                SysprimsErrorCode.INVALID_ARGUMENT,
                "kill_signal 0 is not a valid termination policy",
            )
        wire["kill_signal"] = ksig
    try:
        token: int = _native.containment_spawn(json.dumps(wire, allow_nan=False))
    except _native.RawSysprimsError as exc:
        raise SysprimsError(*exc.args) from None
    return ContainedProcess(token, _internal=True)


# =============================================================================
# RFC 5545 Recurrence (`contract: recurrence/v0`)
# =============================================================================


class RecurrenceRule:
    """Validated, normalized RFC 5545 recurrence rule (`contract: recurrence/v0`)."""

    __slots__ = ("_raw",)

    def __init__(self, _raw: Any, *, _internal: bool = False) -> None:
        if not _internal:
            raise TypeError(
                "RecurrenceRule must be constructed via from_json(), from_document_json(), or from_text()"
            )
        self._raw = _raw

    @classmethod
    def from_json(cls, data: BytesInput) -> RecurrenceRule:
        """Decode and validate a rule from a JSON rule object (`bytes` or `str`)."""
        raw_bytes = _bytes_input(data, "data")
        try:
            return cls(_native.RawRecurrenceRule.from_json(raw_bytes), _internal=True)
        except _native.RawRecurrenceRefusal as exc:
            raise RecurrenceRefusal(*exc.args) from None

    @classmethod
    def from_document_json(cls, data: BytesInput) -> RecurrenceRule:
        """Decode and validate a rule from a capability-enveloped JSON document."""
        raw_bytes = _bytes_input(data, "data")
        try:
            return cls(
                _native.RawRecurrenceRule.from_document_json(raw_bytes), _internal=True
            )
        except _native.RawRecurrenceRefusal as exc:
            raise RecurrenceRefusal(*exc.args) from None

    @classmethod
    def from_text(cls, lines: Sequence[str]) -> RecurrenceRule:
        """Decode and validate a rule from RFC 5545 content lines."""
        if isinstance(lines, (str, bytes, bytearray)) or not isinstance(
            lines, Sequence
        ):
            raise TypeError(
                "lines must be a sequence of strings, not a single str/bytes"
            )
        line_list = list(lines)
        for idx, line in enumerate(line_list):
            if not isinstance(line, str):
                raise TypeError(
                    f"lines[{idx}] must be a str, not {type(line).__name__}"
                )
        try:
            return cls(_native.RawRecurrenceRule.from_text(line_list), _internal=True)
        except _native.RawRecurrenceRefusal as exc:
            raise RecurrenceRefusal(*exc.args) from None

    @property
    def dtstart(self) -> str:
        """Local civil start timestamp (`YYYY-MM-DDTHH:MM:SS`)."""
        return str(self._raw.dtstart())

    @property
    def tzid(self) -> str:
        """IANA time-zone identifier from the compiled tzdb bundle."""
        return str(self._raw.tzid())

    @property
    def freq(self) -> str:
        """Normalized frequency (`MINUTELY`, `HOURLY`, `DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`)."""
        return str(self._raw.freq())

    def to_canonical_json(self) -> bytes:
        """Return RFC 8785 (JCS) canonical UTF-8 bytes of the normalized rule."""
        out: bytes = self._raw.to_canonical_json()
        return out

    def digest(self) -> str:
        """Return `sha256:<hex>` of `to_canonical_json()`."""
        return str(self._raw.digest())

    def to_text(self) -> list[str]:
        """Return canonical RFC 5545 content lines."""
        return list(self._raw.to_text())

    def expand(self, from_utc: str, to_utc: str, limit: int) -> list[str]:
        """Expand occurrences in the half-open UTC range `[from_utc, to_utc)` up to `limit`."""
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError(f"limit must be an int, not {type(limit).__name__}")
        try:
            return list(self._raw.expand(from_utc, to_utc, limit))
        except _native.RawRecurrenceQueryError as exc:
            raise RecurrenceQueryError(*exc.args) from None

    def next_after(self, after_utc: str) -> str | None:
        """Return the earliest occurrence strictly after `after_utc`, or `None` if exhausted."""
        try:
            res: str | None = self._raw.next_after(after_utc)
            return res
        except _native.RawRecurrenceQueryError as exc:
            raise RecurrenceQueryError(*exc.args) from None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, RecurrenceRule):
            return NotImplemented
        return self.to_canonical_json() == other.to_canonical_json()

    def __hash__(self) -> int:
        return hash(self.to_canonical_json())

    def __repr__(self) -> str:
        return f"RecurrenceRule(dtstart={self.dtstart!r}, tzid={self.tzid!r}, freq={self.freq!r})"


def tzdb_version() -> str:
    """Return the IANA tzdb version compiled into `sysprims-recurrence`."""
    return str(_native.tzdb_version())


from .evidence import (  # noqa: E402
    EVIDENCE_CORPUS_DIGEST,
    IDENTITY_EVIDENCE_CONTRACT,
    IDENTITY_EVIDENCE_REQUEST_CONTRACT,
    IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
    IDENTITY_EVIDENCE_REQUEST_README_REVISION,
    IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION,
    IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION,
    MAX_CANONICAL_BYTES,
    MAX_FRESH_VALUE_SECONDS,
    MAX_FUTURE_SKEW_SECONDS,
    MAX_JSON_DEPTH,
    MAX_REPORT_BYTES,
    MAX_REQUEST_BYTES,
    MAX_REQUEST_JSON_DEPTH,
    PUBLIC_KEY_DIGEST_DOMAIN,
    REQUEST_TRANSCRIPT_DOMAIN,
    AdmittedRequest,
    AdmittedWire,
    CollectedHostEvidence,
    CollectedProcessEvidence,
    EvidenceError,
    InMemoryReplayStore,
    admit_and_validate_report,
    admit_identity_evidence_request,
    admit_identity_evidence_request_value,
    admit_report_bytes,
    admit_request_bytes,
    build_identity_evidence_request,
    build_observation_report,
    build_possession_proof_transcript,
    collect_host_identifier,
    collect_process_identifier,
    compare_host_identifiers,
    compare_native_observations,
    compute_public_key_digest,
    compute_request_digest,
    is_valid_fresh_value_token,
    observe_process,
    validate_request_shape,
)
from .signal_manager import (  # noqa: E402
    DoubleTap,
    GraceMs,
    Readiness,
    SignalManager,
    SignalManagerError,
    SignalManagerPolicy,
    SignalManagerReducer,
)
