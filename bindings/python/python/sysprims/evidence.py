# SPDX-License-Identifier: MIT OR Apache-2.0
"""Portable identity-evidence, identity-evidence-request/v0, and live OS observation primitives."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
from typing import Any, Final, Union

from . import _sysprims as _native

BytesInput = Union[bytes, bytearray, memoryview, str]

IDENTITY_EVIDENCE_CONTRACT: Final[str] = _native.IDENTITY_EVIDENCE_CONTRACT
IDENTITY_EVIDENCE_REQUEST_CONTRACT: Final[str] = (
    _native.IDENTITY_EVIDENCE_REQUEST_CONTRACT
)
IDENTITY_EVIDENCE_REQUEST_PROFILE_ID: Final[str] = (
    _native.IDENTITY_EVIDENCE_REQUEST_PROFILE_ID
)
IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION: Final[str] = (
    _native.IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION
)
IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION: Final[str] = (
    _native.IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION
)
IDENTITY_EVIDENCE_REQUEST_README_REVISION: Final[str] = (
    _native.IDENTITY_EVIDENCE_REQUEST_README_REVISION
)
REQUEST_TRANSCRIPT_DOMAIN: Final[str] = _native.REQUEST_TRANSCRIPT_DOMAIN
PUBLIC_KEY_DIGEST_DOMAIN: Final[str] = _native.PUBLIC_KEY_DIGEST_DOMAIN
EVIDENCE_CORPUS_DIGEST: Final[str] = _native.EVIDENCE_CORPUS_DIGEST
MAX_REPORT_BYTES: Final[int] = int(_native.MAX_REPORT_BYTES)
MAX_CANONICAL_BYTES: Final[int] = int(_native.MAX_CANONICAL_BYTES)
MAX_JSON_DEPTH: Final[int] = int(_native.MAX_JSON_DEPTH)
MAX_REQUEST_BYTES: Final[int] = int(_native.MAX_REQUEST_BYTES)
MAX_REQUEST_JSON_DEPTH: Final[int] = int(_native.MAX_REQUEST_JSON_DEPTH)
MAX_FRESH_VALUE_SECONDS: Final[int] = int(_native.MAX_FRESH_VALUE_SECONDS)
MAX_FUTURE_SKEW_SECONDS: Final[int] = int(_native.MAX_FUTURE_SKEW_SECONDS)


class EvidenceError(Exception):
    """Deterministic refusal or collection error carrying a normative `code`."""

    code: str
    message: str

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = str(code)
        self.message = str(message) if message is not None else self.code
        super().__init__(self.message)


@dataclass(frozen=True)
class AdmittedWire:
    """RFC 8785 canonical bytes, `sha256:` digest, and parsed JSON value."""

    canonical_bytes: bytes
    digest: str
    value: Any


@dataclass(frozen=True)
class AdmittedRequest:
    """Admitted `identity-evidence-request/v0` receipt returned after full admission."""

    canonical_bytes: bytes
    envelope_digest: str
    request_digest: str
    request_id: str
    report_id: str
    report_digest: str
    session_key_mode: str
    value: dict[str, Any]


@dataclass(frozen=True)
class CollectedHostEvidence:
    """Live collected `host-identifier:v0` evidence and observation-only report envelope."""

    canonical_report_bytes: bytes
    canonical_payload_bytes: bytes
    report: dict[str, Any]
    payload: dict[str, Any]
    report_digest: str
    payload_digest: str
    composite: dict[str, Any] | None
    composite_uuid_v8: str | None


@dataclass(frozen=True)
class CollectedProcessEvidence:
    """Live collected `process-identifier:v0` evidence and observation-only report envelope."""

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
    """Thread-safe Rust-backed atomic dual-key replay store for `identity-evidence-request/v0`."""

    def __init__(self) -> None:
        self._raw = _native.RawInMemoryReplayStore()


def _to_bytes(
    data: BytesInput, label: str, err_code: str = "request-wire-invalid"
) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        try:
            return data.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise EvidenceError(
                err_code, f"{label} is not valid UTF-8: {exc}"
            ) from None
    raise TypeError(
        f"{label} must be bytes, bytearray, memoryview, or str, not {type(data).__name__}"
    )


def _to_optional_bytes(
    data: bytes | bytearray | memoryview | None, label: str
) -> bytes | None:
    if data is None:
        return None
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{label} must be bytes-like or None, not {type(data).__name__}")


def _to_mapping_json_str(
    value: Mapping[str, Any], label: str, err_code: str = "request-wire-invalid"
) -> str:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be a mapping, not {type(value).__name__}")
    try:
        rendered = json.dumps(dict(value), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise EvidenceError(err_code, f"{label} is not valid JSON: {exc}") from None
    try:
        rendered.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise EvidenceError(
            err_code, f"{label} contains invalid UTF-8 / lone surrogate: {exc}"
        ) from None
    return rendered


def _raise_raw(exc: Exception) -> None:
    if len(exc.args) >= 2:
        raise EvidenceError(str(exc.args[0]), str(exc.args[1])) from None
    if len(exc.args) == 1:
        raise EvidenceError(str(exc.args[0]), str(exc.args[0])) from None
    raise EvidenceError("internal", str(exc)) from None


def _unwrap_wire(triple: tuple[bytes, str, str]) -> AdmittedWire:
    canonical_bytes, digest, value_json = triple
    return AdmittedWire(
        canonical_bytes=bytes(canonical_bytes),
        digest=str(digest),
        value=json.loads(value_json),
    )


def _unwrap_admitted_request(pair: tuple[bytes, str]) -> AdmittedRequest:
    canonical_bytes, meta_json = pair
    meta = json.loads(meta_json)
    return AdmittedRequest(
        canonical_bytes=bytes(canonical_bytes),
        envelope_digest=str(meta["envelope_digest"]),
        request_digest=str(meta["request_digest"]),
        request_id=str(meta["request_id"]),
        report_id=str(meta["report_id"]),
        report_digest=str(meta["report_digest"]),
        session_key_mode=str(meta["session_key_mode"]),
        value=meta["value"],
    )


def _extract_replay_store(
    replay_store: Any,
) -> tuple[Any | None, Callable[..., str] | None]:
    if replay_store is None:
        return None, None
    if isinstance(replay_store, InMemoryReplayStore):
        return replay_store._raw, None
    claim_attr = getattr(replay_store, "atomic_claim", None) or getattr(
        replay_store, "claim", None
    )
    if callable(claim_attr):
        return None, claim_attr
    if callable(replay_store):
        return None, replay_store
    raise TypeError(
        "replay_store must be InMemoryReplayStore, an object with atomic_claim/claim(), callable, or None"
    )


def _serialize_admission_context(
    context: Mapping[str, Any],
) -> tuple[
    str,
    bytes | None,
    bytes | None,
    Callable[..., str] | None,
    Any | None,
    Callable[..., str] | None,
]:
    if not isinstance(context, Mapping):
        raise TypeError(f"context must be a mapping, not {type(context).__name__}")
    supplied_pubkey = _to_optional_bytes(
        context.get("supplied_public_key"), "supplied_public_key"
    )
    supplied_sig = _to_optional_bytes(
        context.get("supplied_signature"), "supplied_signature"
    )
    verifier = context.get("verifier")
    if verifier is not None and not callable(verifier):
        raise TypeError("context['verifier'] must be callable or None")
    builtin_store, custom_claim = _extract_replay_store(context.get("replay_store"))

    wire_ctx: dict[str, Any] = {
        "expected_audience": context["expected_audience"],
        "expected_issuer": context["expected_issuer"],
        "issued_fresh_values": list(context.get("issued_fresh_values", ())),
        "now_utc": context["now_utc"],
    }
    if context.get("commit_now_utc") is not None:
        wire_ctx["commit_now_utc"] = context["commit_now_utc"]
    if context.get("profile_methods") is not None:
        wire_ctx["profile_methods"] = dict(context["profile_methods"])
    if context.get("input_reports") is not None:
        wire_ctx["input_reports"] = dict(context["input_reports"])
    if context.get("crypto_profile_status") is not None:
        wire_ctx["crypto_profile_status"] = context["crypto_profile_status"]
    if context.get("accepted_suites") is not None:
        wire_ctx["accepted_suites"] = list(context["accepted_suites"])
    if context.get("accepted_key_representations") is not None:
        wire_ctx["accepted_key_representations"] = list(
            context["accepted_key_representations"]
        )
    if context.get("max_fresh_value_seconds") is not None:
        wire_ctx["max_fresh_value_seconds"] = context["max_fresh_value_seconds"]
    if context.get("max_future_skew_seconds") is not None:
        wire_ctx["max_future_skew_seconds"] = context["max_future_skew_seconds"]

    return (
        _to_mapping_json_str(wire_ctx, "context"),
        supplied_pubkey,
        supplied_sig,
        verifier,
        builtin_store,
        custom_claim,
    )


# ============================================================================
# Portable Evidence & Report Admission
# ============================================================================


def admit_report_bytes(raw: BytesInput) -> AdmittedWire:
    """Enforce `report-admission:v0` over raw UTF-8 JSON bytes."""
    data = _to_bytes(raw, "raw", "lone_surrogate")
    try:
        return _unwrap_wire(_native.evidence_admit_report_bytes(data))
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def admit_and_validate_report(
    raw: BytesInput,
    *,
    input_reports: Mapping[str, Any] | None = None,
) -> AdmittedWire:
    """Enforce full `identity-evidence/v0` wire, schema, semantic, and DAG admission."""
    data = _to_bytes(raw, "raw", "lone_surrogate")
    inputs_json = (
        _to_mapping_json_str(input_reports, "input_reports", "invalid_json")
        if input_reports is not None
        else None
    )
    try:
        return _unwrap_wire(
            _native.evidence_admit_and_validate_report(data, inputs_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def compare_host_identifiers(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    policy: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    """Deterministically compare two `host-identifier:v0` sides."""
    left_json = _to_mapping_json_str(left, "left", "invalid-payload")
    right_json = _to_mapping_json_str(right, "right", "invalid-payload")
    policy_json = (
        _to_mapping_json_str(policy, "policy", "invalid-evaluation-policy")
        if policy is not None
        else None
    )
    try:
        out: dict[str, str] = json.loads(
            _native.evidence_compare_host_identifiers(
                left_json, right_json, policy_json
            )
        )
        return out
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def compare_native_observations(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    accepted_profile: Mapping[str, str] | None = None,
) -> str:
    """Deterministically compare two `native-process-observation:v0` payloads."""
    base_json = _to_mapping_json_str(baseline, "baseline", "invalid-observation")
    cand_json = _to_mapping_json_str(candidate, "candidate", "invalid-observation")
    pol_json = _to_mapping_json_str(policy, "policy", "invalid-evaluation-policy")
    prof_json = (
        _to_mapping_json_str(
            accepted_profile, "accepted_profile", "invalid-evaluation-policy"
        )
        if accepted_profile is not None
        else None
    )
    try:
        return str(
            _native.evidence_compare_native_observations(
                base_json, cand_json, pol_json, prof_json
            )
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


# ============================================================================
# identity-evidence-request/v0
# ============================================================================


def admit_request_bytes(raw: BytesInput) -> AdmittedWire:
    """Enforce `identity-evidence-request/v0` wire limits (320 KiB/depth 18 outer, 256 KiB/depth 16 inner)."""
    data = _to_bytes(raw, "raw", "request-wire-invalid")
    try:
        return _unwrap_wire(_native.evidence_admit_request_bytes(data))
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def validate_request_shape(request: Mapping[str, Any]) -> None:
    """Validate the closed `identity-evidence-request/v0` outer request schema."""
    req_json = _to_mapping_json_str(request, "request")
    try:
        _native.evidence_validate_request_shape(req_json)
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)


def is_valid_fresh_value_token(value: str) -> bool:
    """Return `True` iff `value` is a canonical unpadded Base64url token encoding >= 128 bits."""
    if not isinstance(value, str):
        raise TypeError(f"value must be str, not {type(value).__name__}")
    return bool(_native.evidence_is_valid_fresh_value_token(value))


def compute_public_key_digest(
    rep_profile_id: str, canonical_pubkey_bytes: bytes | bytearray | memoryview
) -> str:
    """Compute the domain-separated `session_key.public_key_digest`."""
    if not isinstance(rep_profile_id, str):
        raise TypeError(
            f"rep_profile_id must be str, not {type(rep_profile_id).__name__}"
        )
    key_bytes = _to_optional_bytes(canonical_pubkey_bytes, "canonical_pubkey_bytes")
    assert key_bytes is not None
    try:
        return str(
            _native.evidence_compute_public_key_digest(rep_profile_id, key_bytes)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def compute_request_digest(request: Mapping[str, Any]) -> str:
    """Compute `sha256:` over RFC 8785 canonical JSON of the unsigned request core (`proof` removed)."""
    req_json = _to_mapping_json_str(request, "request")
    try:
        return str(_native.evidence_compute_request_digest(req_json))
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def build_possession_proof_transcript(request: Mapping[str, Any]) -> AdmittedWire:
    """Construct the canonical possession-proof signing transcript and its `sha256:` digest."""
    req_json = _to_mapping_json_str(request, "request")
    try:
        return _unwrap_wire(
            _native.evidence_build_possession_proof_transcript(req_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def build_identity_evidence_request(request_input: Mapping[str, Any]) -> AdmittedWire:
    """Build and wire-admit a canonical `identity-evidence-request/v0` envelope."""
    input_json = _to_mapping_json_str(request_input, "request_input")
    try:
        return _unwrap_wire(
            _native.evidence_build_identity_evidence_request(input_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def admit_identity_evidence_request(
    raw: BytesInput, context: Mapping[str, Any]
) -> AdmittedRequest:
    """Evaluate and fail-closed admit raw UTF-8 JSON `identity-evidence-request/v0` bytes.

    `context["profile_methods"]` maps `"<profile_id>@<sha256:revision>"` strings
    (split on the final `@`, so profile IDs containing `@` are supported) to the
    expected evidence method string.
    """
    data = _to_bytes(raw, "raw", "request-wire-invalid")
    ctx_json, pubkey, sig, verifier, builtin_store, custom_claim = (
        _serialize_admission_context(context)
    )
    try:
        return _unwrap_admitted_request(
            _native.evidence_admit_identity_evidence_request(
                data,
                ctx_json,
                pubkey,
                sig,
                verifier,
                builtin_store,
                custom_claim,
            )
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def admit_identity_evidence_request_value(
    request: Mapping[str, Any],
    context: Mapping[str, Any],
) -> AdmittedRequest:
    """Evaluate and fail-closed admit a pre-parsed `identity-evidence-request/v0` mapping.

    `context["profile_methods"]` maps `"<profile_id>@<sha256:revision>"` strings
    (split on the final `@`, so profile IDs containing `@` are supported) to the
    expected evidence method string.
    """
    req_json = _to_mapping_json_str(request, "request")
    ctx_json, pubkey, sig, verifier, builtin_store, custom_claim = (
        _serialize_admission_context(context)
    )
    try:
        return _unwrap_admitted_request(
            _native.evidence_admit_identity_evidence_request_value(
                req_json,
                ctx_json,
                pubkey,
                sig,
                verifier,
                builtin_store,
                custom_claim,
            )
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


# ============================================================================
# Live OS Observation & Identifiers
# ============================================================================


def collect_host_identifier(
    options: Mapping[str, Any] | None = None,
) -> CollectedHostEvidence:
    """Collect live observation-only `host-identifier:v0` evidence and report envelope."""
    opts_json = (
        _to_mapping_json_str(options, "options", "invalid-options")
        if options is not None
        else None
    )
    try:
        canon_report, canon_payload, body_json = (
            _native.evidence_collect_host_identifier(opts_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")
    body = json.loads(body_json)
    return CollectedHostEvidence(
        canonical_report_bytes=bytes(canon_report),
        canonical_payload_bytes=bytes(canon_payload),
        report=body["report"],
        payload=body["payload"],
        report_digest=str(body["report_digest"]),
        payload_digest=str(body["payload_digest"]),
        composite=body["composite"],
        composite_uuid_v8=body["composite_uuid_v8"],
    )


def collect_process_identifier(
    pid: int,
    options: Mapping[str, Any] | None = None,
) -> CollectedProcessEvidence:
    """Collect live `process-identifier:v0` evidence and observation-only report for `pid`."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise TypeError(f"pid must be int, not {type(pid).__name__}")
    opts_json = (
        _to_mapping_json_str(options, "options", "invalid-options")
        if options is not None
        else None
    )
    try:
        canon_report, canon_payload, body_json = (
            _native.evidence_collect_process_identifier(pid, opts_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")
    body = json.loads(body_json)
    return CollectedProcessEvidence(
        canonical_report_bytes=bytes(canon_report),
        canonical_payload_bytes=bytes(canon_payload),
        identifier=body["identifier"],
        host_scope=body["host_scope"],
        report=body["report"],
        payload=body["payload"],
        report_digest=str(body["report_digest"]),
        payload_digest=str(body["payload_digest"]),
        uuid_v8=str(body["uuid_v8"]),
    )


def observe_process(
    pid: int,
    host_scope: Mapping[str, Any],
    options: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect a read-only `native-process-observation:v0` payload for `pid`."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        raise TypeError(f"pid must be int, not {type(pid).__name__}")
    scope_json = _to_mapping_json_str(host_scope, "host_scope", "invalid-host-scope")
    opts_json = (
        _to_mapping_json_str(options, "options", "invalid-options")
        if options is not None
        else None
    )
    try:
        out: dict[str, Any] = json.loads(
            _native.evidence_observe_process(pid, scope_json, opts_json)
        )
        return out
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")


def build_observation_report(
    observation: Mapping[str, Any],
    metadata: Mapping[str, Any] | None = None,
) -> AdmittedWire:
    """Wrap a collected `native-process-observation:v0` payload in an observation-only report."""
    obs_json = _to_mapping_json_str(observation, "observation", "invalid-observation")
    meta_json = (
        _to_mapping_json_str(metadata, "metadata", "invalid-metadata")
        if metadata is not None
        else None
    )
    try:
        return _unwrap_wire(
            _native.evidence_build_observation_report(obs_json, meta_json)
        )
    except _native.RawEvidenceError as exc:
        _raise_raw(exc)
        raise AssertionError("unreachable")
