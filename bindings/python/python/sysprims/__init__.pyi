# SPDX-License-Identifier: MIT OR Apache-2.0

from collections.abc import Mapping, Sequence
from enum import IntEnum
from typing import Any, Final, Union

__version__: Final[str]

RECURRENCE_CONTRACT: Final[str]
RECURRENCE_CORPUS_DIGEST: Final[str]
RECURRENCE_REFUSAL_REASONS: Final[tuple[str, ...]]

SIGHUP: Final[int]
SIGINT: Final[int]
SIGQUIT: Final[int]
SIGKILL: Final[int]
SIGPIPE: Final[int]
SIGALRM: Final[int]
SIGTERM: Final[int]
SIGUSR1: Final[int]
SIGUSR2: Final[int]
MAX_SAFE_PID: Final[int]

BytesInput = Union[bytes, bytearray, memoryview, str]

class SysprimsErrorCode(IntEnum):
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
    code: SysprimsErrorCode
    message: str
    def __init__(self, code: SysprimsErrorCode | int, message: str) -> None: ...

class RecurrenceRefusal(ValueError):
    reason: str
    detail: str
    def __init__(self, reason: str, detail: str) -> None: ...

class RecurrenceQueryError(RuntimeError):
    kind: str
    message: str
    def __init__(self, kind: str, message: str) -> None: ...

class CatalogError(ValueError):
    code: str
    detail: str
    def __init__(self, code: str, detail: str) -> None: ...

def abi_version() -> int: ...
def platform() -> str: ...
def proc_get(
    pid: int,
    *,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]: ...
def process_list(
    filter: Mapping[str, Any] | None = None,
    *,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]: ...
def listening_ports(filter: Mapping[str, Any] | None = None) -> dict[str, Any]: ...
def list_fds(pid: int, filter: Mapping[str, Any] | None = None) -> dict[str, Any]: ...
def wait_pid(pid: int, timeout_ms: int) -> dict[str, Any]: ...
def descendants(
    root_pid: int,
    *,
    max_levels: int | None = None,
    filter: Mapping[str, Any] | None = None,
    cpu_mode: str | None = None,
    sample_duration_ms: int | None = None,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]: ...
def kill_descendants(
    root_pid: int,
    *,
    signal: int = ...,
    max_levels: int | None = None,
    filter: Mapping[str, Any] | None = None,
    cpu_mode: str | None = None,
    sample_duration_ms: int | None = None,
    cascade: bool = False,
) -> dict[str, Any]: ...
def guard_step(config: Mapping[str, Any]) -> dict[str, Any]: ...
def ancestors(
    pid: int,
    *,
    max_depth: int = 64,
    include_env: bool = False,
    include_threads: bool = False,
) -> dict[str, Any]: ...
def self_getpgid() -> int: ...
def self_getsid() -> int: ...
def validate_pid(pid: int) -> None: ...
def validate_pgid(pgid: int) -> None: ...
def signal_send(pid: int, signal: int) -> None: ...
def signal_send_group(pgid: int, signal: int) -> None: ...
def terminate(pid: int) -> None: ...
def force_kill(pid: int) -> None: ...
def terminate_group(pgid: int) -> None: ...
def force_kill_group(pgid: int) -> None: ...
def kill_many(pids: Sequence[int], signal: int) -> dict[str, Any]: ...
def terminate_many(pids: Sequence[int]) -> dict[str, Any]: ...
def force_kill_many(pids: Sequence[int]) -> dict[str, Any]: ...
def resolve_signal_name(signal_name: str) -> int: ...
def match_signal_names(pattern: str) -> list[str]: ...
def kill_by_name(pid: int, signal_name: str) -> None: ...
def kill_group_by_name(pgid: int, signal_name: str) -> None: ...
def catalog_source() -> dict[str, Any]: ...
def list_catalog_signals() -> list[dict[str, Any]]: ...
def shell_presentation() -> dict[str, Any]: ...
def resolve_signal(query: str) -> dict[str, Any]: ...
def resolve_signal_number(platform: str, number: int) -> dict[str, Any]: ...
def exit_code_info(code_or_name: int | str) -> dict[str, Any]: ...
def map_bsd_to_fulmen(code: int) -> dict[str, Any] | None: ...
def map_fulmen_to_bsd(code: int) -> dict[str, Any] | None: ...
def compare_profile_code(
    code: int, left_profile: str, right_profile: str
) -> dict[str, Any]: ...
def shell_signal_exit_code(signal_id: str, platform: str) -> int: ...
def interpret_observed_exit(kind: str, value: int, platform: str) -> dict[str, Any]: ...

class SignalBinding:
    BOUND: Final[str]
    CHECKED_NUMERIC: Final[str]

class ProcessHandle:
    @property
    def pid(self) -> int: ...
    @property
    def start_identity(self) -> str: ...
    @property
    def binding(self) -> str: ...
    @property
    def closed(self) -> bool: ...
    def exited(self) -> bool: ...
    def signal(self, sig: int) -> str: ...
    def signal_by_name(self, signal_name: str) -> str: ...
    def terminate(self) -> str: ...
    def force_kill(self) -> str: ...
    def close(self) -> None: ...
    def __enter__(self) -> ProcessHandle: ...
    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None: ...

def open_process_handle(
    pid: int,
    *,
    expected_start_identity: str | None = None,
) -> ProcessHandle: ...
def open_process_handle_verified(
    pid: int,
    expected_start_identity: str,
) -> ProcessHandle: ...
def terminate_tree(
    pid: int,
    config: Mapping[str, Any] | None = None,
) -> dict[str, Any]: ...
def run_with_timeout(
    command: str,
    args: Sequence[str] = (),
    *,
    timeout_ms: int,
    kill_after_ms: int | None = None,
    signal: int | None = None,
    grouping: str = "group_by_default",
    preserve_status: bool = False,
) -> dict[str, Any]: ...
def run_setsid(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    wait: bool = False,
    schema_id: str | None = None,
) -> dict[str, Any]: ...
def run_nohup(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    wait: bool = False,
    output_file: str | None = None,
    schema_id: str | None = None,
) -> dict[str, Any]: ...
def spawn_in_group(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    schema_id: str | None = None,
) -> dict[str, Any]: ...

class ContainedProcess:
    @property
    def closed(self) -> bool: ...
    def identity(self) -> dict[str, Any]: ...
    def poll(self) -> dict[str, Any]: ...
    def wait(self, timeout_ms: int | None = None) -> dict[str, Any]: ...
    def terminate(self) -> dict[str, Any]: ...
    def close(self) -> None: ...
    def __enter__(self) -> ContainedProcess: ...
    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None: ...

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
) -> ContainedProcess: ...

class RecurrenceRule:
    @classmethod
    def from_json(cls, data: BytesInput) -> RecurrenceRule: ...
    @classmethod
    def from_document_json(cls, data: BytesInput) -> RecurrenceRule: ...
    @classmethod
    def from_text(cls, lines: Sequence[str]) -> RecurrenceRule: ...
    @property
    def dtstart(self) -> str: ...
    @property
    def tzid(self) -> str: ...
    @property
    def freq(self) -> str: ...
    def to_canonical_json(self) -> bytes: ...
    def digest(self) -> str: ...
    def to_text(self) -> list[str]: ...
    def expand(self, from_utc: str, to_utc: str, limit: int) -> list[str]: ...
    def next_after(self, after_utc: str) -> str | None: ...

def tzdb_version() -> str: ...

class SignalManagerError(Exception):
    reason_code: str
    message: str
    def __init__(self, reason_code: str, message: str) -> None: ...

class DoubleTap:
    window_ms: int
    exit_code: int
    def __init__(self, window_ms: int, exit_code: int) -> None: ...
    @classmethod
    def from_catalog(cls) -> DoubleTap: ...

class GraceMs:
    int: int | None
    term: int | None
    def __init__(self, int: int | None = None, term: int | None = None) -> None: ...

class SignalManagerPolicy:
    subscriptions: tuple[str, ...]
    double_tap: DoubleTap | None
    grace_ms: GraceMs
    def __init__(
        self,
        subscriptions: tuple[str, ...] = ("int", "term"),
        double_tap: DoubleTap | None = None,
        grace_ms: GraceMs = ...,
    ) -> None: ...
    def to_wire_json(self) -> str: ...

class Readiness:
    subscribed: tuple[str, ...]
    skipped: tuple[str, ...]

class SignalManagerReducer:
    def __init__(
        self,
        policy: SignalManagerPolicy | Mapping[str, Any] | None = None,
    ) -> None: ...
    def policy(self) -> dict[str, Any]: ...
    def state(self) -> dict[str, Any]: ...
    def step(self, event: Mapping[str, Any]) -> dict[str, Any]: ...

class SignalManager:
    def __init__(
        self,
        policy: SignalManagerPolicy | Mapping[str, Any] | None = None,
    ) -> None: ...
    def policy(self) -> dict[str, Any]: ...
    def state(self) -> dict[str, Any]: ...
    def on(self, signal_id: str, handler: Any) -> None: ...
    def on_shutdown(self, hook: Any) -> None: ...
    def on_reload(self, hook: Any) -> None: ...
    def on_diagnostic(self, sink: Any) -> None: ...
    def set_exit_adapter(self, adapter: Any | None) -> None: ...
    def start(self) -> Readiness: ...
    def stop(self) -> None: ...
    def wait(self, timeout: float | None = None) -> bool: ...
    def close(self) -> None: ...
    def __enter__(self) -> SignalManager: ...
    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None: ...

IDENTITY_EVIDENCE_CONTRACT: Final[str]
IDENTITY_EVIDENCE_REQUEST_CONTRACT: Final[str]
IDENTITY_EVIDENCE_REQUEST_PROFILE_ID: Final[str]
IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION: Final[str]
IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION: Final[str]
IDENTITY_EVIDENCE_REQUEST_README_REVISION: Final[str]
REQUEST_TRANSCRIPT_DOMAIN: Final[str]
PUBLIC_KEY_DIGEST_DOMAIN: Final[str]
EVIDENCE_CORPUS_DIGEST: Final[str]
MAX_REPORT_BYTES: Final[int]
MAX_CANONICAL_BYTES: Final[int]
MAX_JSON_DEPTH: Final[int]
MAX_REQUEST_BYTES: Final[int]
MAX_REQUEST_JSON_DEPTH: Final[int]
MAX_FRESH_VALUE_SECONDS: Final[int]
MAX_FUTURE_SKEW_SECONDS: Final[int]

class EvidenceError(Exception):
    code: str
    message: str
    def __init__(self, code: str, message: str | None = None) -> None: ...

class AdmittedWire:
    canonical_bytes: bytes
    digest: str
    value: Any

class AdmittedRequest:
    canonical_bytes: bytes
    envelope_digest: str
    request_digest: str
    request_id: str
    report_id: str
    report_digest: str
    session_key_mode: str
    value: dict[str, Any]

class CollectedHostEvidence:
    canonical_report_bytes: bytes
    canonical_payload_bytes: bytes
    report: dict[str, Any]
    payload: dict[str, Any]
    report_digest: str
    payload_digest: str
    composite: dict[str, Any] | None
    composite_uuid_v8: str | None

class CollectedProcessEvidence:
    canonical_report_bytes: bytes
    canonical_payload_bytes: bytes
    identifier: dict[str, Any]
    host_scope: dict[str, Any]
    report: dict[str, Any]
    payload: dict[str, Any]
    report_digest: str
    payload_digest: str
    uuid_v8: str

class InMemoryReplayStore:
    def __init__(self) -> None: ...

def admit_report_bytes(raw: BytesInput) -> AdmittedWire: ...
def admit_and_validate_report(
    raw: BytesInput,
    *,
    input_reports: Mapping[str, Any] | None = None,
) -> AdmittedWire: ...
def compare_host_identifiers(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, str]: ...
def compare_native_observations(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    accepted_profile: Mapping[str, str] | None = None,
) -> str: ...
def admit_request_bytes(raw: BytesInput) -> AdmittedWire: ...
def validate_request_shape(request: Mapping[str, Any] | str) -> None: ...
def is_valid_fresh_value_token(value: str) -> bool: ...
def compute_public_key_digest(
    rep_profile_id: str,
    canonical_pubkey_bytes: bytes | bytearray | memoryview,
) -> str: ...
def compute_request_digest(request: Mapping[str, Any] | str) -> str: ...
def build_possession_proof_transcript(request: Mapping[str, Any] | str) -> AdmittedWire: ...
def build_identity_evidence_request(request_input: Mapping[str, Any]) -> AdmittedWire: ...
def admit_identity_evidence_request(
    raw: BytesInput,
    context: Mapping[str, Any],
) -> AdmittedRequest: ...
def admit_identity_evidence_request_value(
    request: Mapping[str, Any] | str,
    context: Mapping[str, Any],
) -> AdmittedRequest: ...
def collect_host_identifier(
    options: Mapping[str, Any] | None = None,
) -> CollectedHostEvidence: ...
def collect_process_identifier(
    pid: int,
    options: Mapping[str, Any] | None = None,
) -> CollectedProcessEvidence: ...
def observe_process(
    pid: int,
    host_scope: Mapping[str, Any],
    options: Mapping[str, Any] | None = None,
) -> dict[str, Any]: ...
def build_observation_report(
    observation: Mapping[str, Any],
    metadata: Mapping[str, Any] | None = None,
) -> AdmittedWire: ...
