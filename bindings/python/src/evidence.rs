// SPDX-License-Identifier: MIT OR Apache-2.0

//! PyO3 bindings for `sysprims-evidence` and live `sysprims_proc::observation`
//! collectors (`host-identifier:v0`, `process-identifier:v0`,
//! `native-process-observation:v0`, `identity-evidence/v0`, and
//! `identity-evidence-request/v0`).
//!
//! Security and callback invariants:
//! - `#![forbid(unsafe_code)]` is inherited from `bindings/python/Cargo.toml`.
//! - Caller-supplied `SignatureVerifier` and custom `RequestReplayStore`
//!   callbacks execute synchronously on owned byte copies (`bytes`) with no
//!   Rust mutex held across callbacks; any exception or invalid return fails
//!   closed (`proof-verifier-unavailable` / `request-replay-store-unavailable`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sysprims_evidence::{
    admit_and_validate_report, admit_identity_evidence_request,
    admit_identity_evidence_request_value, admit_report_bytes, admit_request_bytes,
    build_identity_evidence_request, build_possession_proof_transcript, compare_host_identifiers,
    compare_native_observations_json, compute_public_key_digest, compute_request_digest,
    is_valid_fresh_value_token, validate_request_shape, AdmittedRequest, AdmittedWire,
    CryptoProfileStatus, EvidenceError, FreshValue, HostComparePolicy, HostCompareSide,
    InMemoryReplayStore, IssuedFreshValue, Principal, ProfileRef, ReplayClaimOutcome,
    RequestAdmissionContext, RequestBuildInput, RequestInputReport, RequestProof,
    RequestReplayStore, RequestSessionKey, RequestTool, SessionKeyBindingMode, SignatureVerifier,
    SignatureVerifyResult, WireRefusal, CORPUS_DIGEST, IDENTITY_EVIDENCE_CONTRACT,
    IDENTITY_EVIDENCE_REQUEST_CONTRACT, IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
    IDENTITY_EVIDENCE_REQUEST_README_REVISION, IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION,
    IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION, MAX_CANONICAL_BYTES, MAX_FRESH_VALUE_SECONDS,
    MAX_FUTURE_SKEW_SECONDS, MAX_JSON_DEPTH, MAX_REPORT_BYTES, MAX_REQUEST_BYTES,
    MAX_REQUEST_JSON_DEPTH, PUBLIC_KEY_DIGEST_DOMAIN, REQUEST_TRANSCRIPT_DOMAIN,
};
use sysprims_proc::observation::{
    accepted_observation_profile, build_observation_report, collect_host_identifier,
    collect_process_identifier, observe_process, CapabilityProbe, CollectorRefusal,
    HostCollectionError, HostCollectionOptions, HostScope, ObservationOptions,
    ProcessCollectionError, ProcessCollectionOptions, ReportMetadata,
};

create_exception!(_sysprims, RawEvidenceError, PyException);

fn py_evidence_err(err: EvidenceError) -> PyErr {
    RawEvidenceError::new_err((err.code.clone(), err.to_string()))
}

fn py_wire_err(err: WireRefusal) -> PyErr {
    RawEvidenceError::new_err((err.code.clone(), err.code))
}

fn py_code_err(code: impl Into<String>, message: impl Into<String>) -> PyErr {
    RawEvidenceError::new_err((code.into(), message.into()))
}

fn py_host_err(err: HostCollectionError) -> PyErr {
    let code = match &err {
        HostCollectionError::InvalidNamespace(_) => "invalid-namespace",
        HostCollectionError::InvalidHostSubjectKind(_) => "invalid-host-subject-kind",
        HostCollectionError::InvalidObservedAt => "invalid-observed-at",
        HostCollectionError::InvalidProducerRevision => "invalid-producer-revision",
        HostCollectionError::ContractViolation(_) => "contract-violation",
        HostCollectionError::CanonicalizationFailed(_) => "canonicalization-failed",
    };
    py_code_err(code, err.to_string())
}

fn py_process_err(err: ProcessCollectionError) -> PyErr {
    let code = match &err {
        ProcessCollectionError::InvalidPid(_) => "invalid-pid",
        ProcessCollectionError::InvalidNamespace(_) => "invalid-namespace",
        ProcessCollectionError::InvalidHostNamespace(_) => "invalid-host-namespace",
        ProcessCollectionError::InvalidObservedAt => "invalid-observed-at",
        ProcessCollectionError::HostCollection(_) => "host-collection-failed",
        ProcessCollectionError::ObservationFailed(_) => "observation-failed",
        ProcessCollectionError::ContractViolation(_) => "contract-violation",
        ProcessCollectionError::CanonicalizationFailed(_) => "canonicalization-failed",
    };
    py_code_err(code, err.to_string())
}

fn py_collector_err(err: CollectorRefusal) -> PyErr {
    py_code_err(err.code.clone(), err.to_string())
}

fn parse_json_value(raw: &str, err_code: &'static str) -> PyResult<Value> {
    serde_json::from_str(raw).map_err(|err| py_code_err(err_code, format!("invalid JSON: {err}")))
}

fn wire_to_py_tuple<'py>(
    py: Python<'py>,
    wire: AdmittedWire,
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let value_json = serde_json::to_string(&wire.value)
        .map_err(|err| py_code_err("internal", format!("failed to serialize wire value: {err}")))?;
    Ok((
        PyBytes::new(py, &wire.canonical_bytes),
        wire.digest,
        value_json,
    ))
}

fn admitted_request_to_py_tuple<'py>(
    py: Python<'py>,
    admitted: AdmittedRequest,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    let meta = json!({
        "envelope_digest": admitted.envelope_digest,
        "request_digest": admitted.request_digest,
        "request_id": admitted.request_id,
        "report_id": admitted.report_id,
        "report_digest": admitted.report_digest,
        "session_key_mode": admitted.session_key_mode.as_str(),
        "value": admitted.value,
    });
    let meta_json = serde_json::to_string(&meta).map_err(|err| {
        py_code_err(
            "internal",
            format!("failed to serialize admitted request: {err}"),
        )
    })?;
    Ok((PyBytes::new(py, &admitted.canonical_bytes), meta_json))
}

/// Thread-safe Rust-backed in-memory replay store for `identity-evidence-request/v0`.
#[pyclass]
pub struct RawInMemoryReplayStore {
    inner: InMemoryReplayStore,
}

#[pymethods]
impl RawInMemoryReplayStore {
    #[new]
    fn new() -> Self {
        Self {
            inner: InMemoryReplayStore::new(),
        }
    }
}

struct PySignatureVerifier<'py> {
    py: Python<'py>,
    func: Bound<'py, PyAny>,
}

impl SignatureVerifier for PySignatureVerifier<'_> {
    fn verify(
        &self,
        suite: &ProfileRef,
        key_representation: &ProfileRef,
        public_key_bytes: &[u8],
        transcript_bytes: &[u8],
        signature_bytes: &[u8],
    ) -> SignatureVerifyResult {
        let suite_dict = PyDict::new(self.py);
        if suite_dict.set_item("id", &suite.id).is_err()
            || suite_dict.set_item("revision", &suite.revision).is_err()
        {
            return SignatureVerifyResult::Unavailable;
        }
        let key_rep_dict = PyDict::new(self.py);
        if key_rep_dict.set_item("id", &key_representation.id).is_err()
            || key_rep_dict
                .set_item("revision", &key_representation.revision)
                .is_err()
        {
            return SignatureVerifyResult::Unavailable;
        }
        // Pass fresh owned Python bytes copies so callbacks cannot alias Rust buffers.
        let py_pubkey = PyBytes::new(self.py, public_key_bytes);
        let py_transcript = PyBytes::new(self.py, transcript_bytes);
        let py_sig = PyBytes::new(self.py, signature_bytes);

        let Ok(result) =
            self.func
                .call1((suite_dict, key_rep_dict, py_pubkey, py_transcript, py_sig))
        else {
            return SignatureVerifyResult::Unavailable;
        };
        let Ok(verdict) = result.extract::<String>() else {
            return SignatureVerifyResult::Unavailable;
        };
        match verdict.as_str() {
            "valid" => SignatureVerifyResult::Valid,
            "invalid" => SignatureVerifyResult::Invalid,
            _ => SignatureVerifyResult::Unavailable,
        }
    }
}

struct PyCustomReplayStore<'py> {
    py: Python<'py>,
    claim_fn: Bound<'py, PyAny>,
}

impl RequestReplayStore for PyCustomReplayStore<'_> {
    fn atomic_claim(
        &self,
        issuer: &Principal,
        fresh_value: &str,
        request_id: &str,
        expires_at_unix: i64,
        commit_now_unix: i64,
    ) -> ReplayClaimOutcome {
        let issuer_dict = PyDict::new(self.py);
        if issuer_dict
            .set_item("namespace", &issuer.namespace)
            .is_err()
            || issuer_dict.set_item("value", &issuer.value).is_err()
        {
            return ReplayClaimOutcome::Unavailable;
        }
        let Ok(result) = self.claim_fn.call1((
            issuer_dict,
            fresh_value,
            request_id,
            expires_at_unix,
            commit_now_unix,
        )) else {
            return ReplayClaimOutcome::Unavailable;
        };
        let Ok(outcome) = result.extract::<String>() else {
            return ReplayClaimOutcome::Unavailable;
        };
        match outcome.as_str() {
            "claimed" => ReplayClaimOutcome::Claimed,
            "fresh_value_expired" => ReplayClaimOutcome::FreshValueExpired,
            "fresh_value_replayed" | "duplicate_fresh_value" => {
                ReplayClaimOutcome::FreshValueReplayed
            }
            "request_id_replayed" | "duplicate_request_id" => ReplayClaimOutcome::RequestIdReplayed,
            _ => ReplayClaimOutcome::Unavailable,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePrincipal {
    namespace: String,
    value: String,
}

impl From<WirePrincipal> for Principal {
    fn from(w: WirePrincipal) -> Self {
        Principal::new(w.namespace, w.value)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProfileRef {
    id: String,
    revision: String,
}

impl From<WireProfileRef> for ProfileRef {
    fn from(w: WireProfileRef) -> Self {
        ProfileRef::new(w.id, w.revision)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFreshValue {
    value: String,
    issuer: WirePrincipal,
    issued_at: String,
    expires_at: String,
}

impl From<WireFreshValue> for FreshValue {
    fn from(w: WireFreshValue) -> Self {
        FreshValue {
            value: w.value,
            issuer: w.issuer.into(),
            issued_at: w.issued_at,
            expires_at: w.expires_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIssuedFreshValue {
    fresh_value: WireFreshValue,
    audience: WirePrincipal,
}

impl From<WireIssuedFreshValue> for IssuedFreshValue {
    fn from(w: WireIssuedFreshValue) -> Self {
        IssuedFreshValue {
            fresh_value: w.fresh_value.into(),
            audience: w.audience.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestTool {
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestSessionKey {
    key_ref: String,
    representation_profile: WireProfileRef,
    public_key_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestProof {
    suite: WireProfileRef,
    transcript_digest: String,
    signature_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestBuildInput {
    request_id: String,
    created_at: String,
    audience: WirePrincipal,
    fresh_value: WireFreshValue,
    report: Value,
    tool: WireRequestTool,
    session_key_mode: String,
    #[serde(default)]
    session_key: Option<WireRequestSessionKey>,
    #[serde(default)]
    proof: Option<WireRequestProof>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequestAdmissionContext {
    expected_audience: WirePrincipal,
    expected_issuer: WirePrincipal,
    #[serde(default)]
    issued_fresh_values: Vec<WireIssuedFreshValue>,
    now_utc: String,
    #[serde(default)]
    commit_now_utc: Option<String>,
    #[serde(default)]
    profile_methods: BTreeMap<String, String>,
    #[serde(default)]
    input_reports: BTreeMap<String, Value>,
    #[serde(default)]
    crypto_profile_status: Option<String>,
    #[serde(default)]
    accepted_suites: Vec<WireProfileRef>,
    #[serde(default)]
    accepted_key_representations: Vec<WireProfileRef>,
    #[serde(default)]
    max_fresh_value_seconds: Option<i64>,
    #[serde(default)]
    max_future_skew_seconds: Option<i64>,
}

fn parse_session_key_mode(raw: &str) -> PyResult<SessionKeyBindingMode> {
    match raw {
        "present" => Ok(SessionKeyBindingMode::Present),
        "deferred" => Ok(SessionKeyBindingMode::Deferred),
        "not-possible" => Ok(SessionKeyBindingMode::NotPossible),
        _ => Err(py_code_err(
            "request-bindings-mismatch",
            format!("unsupported session_key_mode: {raw}"),
        )),
    }
}

fn parse_crypto_profile_status(raw: Option<&str>) -> PyResult<CryptoProfileStatus> {
    match raw.unwrap_or("not-selected") {
        "not-selected" => Ok(CryptoProfileStatus::NotSelected),
        "selected" => Ok(CryptoProfileStatus::Selected),
        other => Err(py_code_err(
            "request-shape-invalid",
            format!("invalid crypto_profile_status: {other}"),
        )),
    }
}

fn parse_profile_methods(wire: BTreeMap<String, String>) -> PyResult<BTreeMap<ProfileRef, String>> {
    let mut out = BTreeMap::new();
    for (k, method) in wire {
        let Some((id, revision)) = k.rsplit_once('@') else {
            return Err(py_code_err(
                "request-evidence-invalid",
                format!("profile_methods key must be '<id>@<revision>', got: {k}"),
            ));
        };
        out.insert(ProfileRef::new(id, revision), method);
    }
    Ok(out)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireHostCollectionOptions {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    host_subject_kind: Option<String>,
    #[serde(default)]
    probe_dmi_product_uuid: Option<bool>,
    #[serde(default)]
    observed_at: Option<String>,
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    producer_revision: Option<String>,
    #[serde(default)]
    root_dir: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProcessCollectionOptions {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    host_namespace: Option<String>,
    #[serde(default)]
    observed_at: Option<String>,
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    producer_revision: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireObservationOptions {
    #[serde(default)]
    subject_ref: Option<String>,
    #[serde(default)]
    observed_at: Option<String>,
    #[serde(default)]
    probe_security_principal: Option<bool>,
    #[serde(default)]
    include_namespace_context_digest: Option<bool>,
    #[serde(default)]
    include_executable_digest: Option<bool>,
    #[serde(default)]
    include_arguments_digest: Option<bool>,
    #[serde(default)]
    include_security_context_digest: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCapabilityProbe {
    provider: String,
    status: String,
    reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireReportMetadata {
    #[serde(default)]
    report_id: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    producer_name: Option<String>,
    #[serde(default)]
    producer_revision: Option<String>,
    #[serde(default)]
    host_subject_id: Option<String>,
    #[serde(default)]
    evidence_id: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    collector: Option<String>,
    #[serde(default)]
    exit_handle_capability: Option<WireCapabilityProbe>,
}

#[derive(Debug, Serialize)]
struct WireHostCompareVerdict {
    outcome: &'static str,
    code: &'static str,
    qualified: String,
}

// ============================================================================
// Portable Evidence & Report Admission
// ============================================================================

#[pyfunction]
fn evidence_admit_report_bytes<'py>(
    py: Python<'py>,
    raw: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let wire = admit_report_bytes(raw).map_err(|err| py_code_err(err.code.clone(), err.code))?;
    wire_to_py_tuple(py, wire)
}

#[pyfunction]
#[pyo3(signature = (raw, input_reports_json=None))]
fn evidence_admit_and_validate_report<'py>(
    py: Python<'py>,
    raw: &[u8],
    input_reports_json: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let inputs: Option<BTreeMap<String, Value>> = match input_reports_json {
        Some(text) if !text.trim().is_empty() => {
            Some(serde_json::from_str(text).map_err(|err| {
                py_code_err("invalid_json", format!("invalid input_reports JSON: {err}"))
            })?)
        }
        _ => None,
    };
    let wire = admit_and_validate_report(raw, inputs.as_ref()).map_err(py_evidence_err)?;
    wire_to_py_tuple(py, wire)
}

#[pyfunction]
#[pyo3(signature = (left_json, right_json, policy_json=None))]
fn evidence_compare_host_identifiers(
    left_json: &str,
    right_json: &str,
    policy_json: Option<&str>,
) -> PyResult<String> {
    let left: HostCompareSide = serde_json::from_str(left_json)
        .map_err(|err| py_code_err("invalid-payload", format!("invalid left side JSON: {err}")))?;
    let right: HostCompareSide = serde_json::from_str(right_json)
        .map_err(|err| py_code_err("invalid-payload", format!("invalid right side JSON: {err}")))?;
    let policy: HostComparePolicy = match policy_json {
        Some(text) if !text.trim().is_empty() => serde_json::from_str(text).map_err(|err| {
            py_code_err(
                "invalid-evaluation-policy",
                format!("invalid policy JSON: {err}"),
            )
        })?,
        _ => HostComparePolicy::default(),
    };
    let verdict = compare_host_identifiers(&left, &right, &policy);
    let out = WireHostCompareVerdict {
        outcome: verdict.outcome.as_str(),
        code: verdict.code.as_str(),
        qualified: verdict.qualified_slug(),
    };
    serde_json::to_string(&out)
        .map_err(|err| py_code_err("internal", format!("failed to serialize verdict: {err}")))
}

#[pyfunction]
#[pyo3(signature = (baseline_json, candidate_json, policy_json, accepted_profile_json=None))]
fn evidence_compare_native_observations(
    baseline_json: &str,
    candidate_json: &str,
    policy_json: &str,
    accepted_profile_json: Option<&str>,
) -> PyResult<String> {
    let baseline = parse_json_value(baseline_json, "invalid-observation")?;
    let candidate = parse_json_value(candidate_json, "invalid-observation")?;
    let policy = parse_json_value(policy_json, "invalid-evaluation-policy")?;
    let profile: ProfileRef = match accepted_profile_json {
        Some(text) if !text.trim().is_empty() => {
            let wire: WireProfileRef = serde_json::from_str(text).map_err(|err| {
                py_code_err(
                    "invalid-evaluation-policy",
                    format!("invalid accepted_profile JSON: {err}"),
                )
            })?;
            wire.into()
        }
        _ => accepted_observation_profile(),
    };
    let outcome = compare_native_observations_json(&baseline, &candidate, &policy, &profile);
    Ok(outcome.as_code())
}

// ============================================================================
// identity-evidence-request/v0
// ============================================================================

#[pyfunction]
fn evidence_admit_request_bytes<'py>(
    py: Python<'py>,
    raw: &[u8],
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let wire = admit_request_bytes(raw).map_err(py_evidence_err)?;
    wire_to_py_tuple(py, wire)
}

#[pyfunction]
fn evidence_validate_request_shape(request_json: &str) -> PyResult<()> {
    let value = parse_json_value(request_json, "request-wire-invalid")?;
    validate_request_shape(&value).map_err(py_evidence_err)
}

#[pyfunction]
fn evidence_is_valid_fresh_value_token(value: &str) -> bool {
    is_valid_fresh_value_token(value)
}

#[pyfunction]
fn evidence_compute_public_key_digest(
    rep_profile_id: &str,
    canonical_pubkey_bytes: &[u8],
) -> PyResult<String> {
    compute_public_key_digest(rep_profile_id, canonical_pubkey_bytes).map_err(py_evidence_err)
}

#[pyfunction]
fn evidence_compute_request_digest(request_json: &str) -> PyResult<String> {
    let value = parse_json_value(request_json, "request-wire-invalid")?;
    compute_request_digest(&value).map_err(py_evidence_err)
}

#[pyfunction]
fn evidence_build_possession_proof_transcript<'py>(
    py: Python<'py>,
    request_json: &str,
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let req_val = parse_json_value(request_json, "request-wire-invalid")?;
    let wire = build_possession_proof_transcript(&req_val).map_err(py_evidence_err)?;
    wire_to_py_tuple(py, wire)
}

#[pyfunction]
fn evidence_build_identity_evidence_request<'py>(
    py: Python<'py>,
    input_json: &str,
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let wire_in: WireRequestBuildInput = serde_json::from_str(input_json).map_err(|err| {
        py_code_err(
            "request-shape-invalid",
            format!("invalid request build input JSON: {err}"),
        )
    })?;
    let mode = parse_session_key_mode(&wire_in.session_key_mode)?;
    let input = RequestBuildInput {
        request_id: wire_in.request_id,
        created_at: wire_in.created_at,
        audience: wire_in.audience.into(),
        fresh_value: wire_in.fresh_value.into(),
        report: wire_in.report,
        tool: RequestTool {
            name: wire_in.tool.name,
            version: wire_in.tool.version,
        },
        session_key_mode: mode,
        session_key: wire_in.session_key.map(|sk| RequestSessionKey {
            key_ref: sk.key_ref,
            representation_profile: sk.representation_profile.into(),
            public_key_digest: sk.public_key_digest,
        }),
        proof: wire_in.proof.map(|p| RequestProof {
            suite: p.suite.into(),
            transcript_digest: p.transcript_digest,
            signature_digest: p.signature_digest,
        }),
    };
    let wire = build_identity_evidence_request(&input).map_err(py_evidence_err)?;
    wire_to_py_tuple(py, wire)
}

#[allow(clippy::too_many_arguments)]
fn run_request_admission<'py>(
    py: Python<'py>,
    raw_bytes: Option<&[u8]>,
    request_json: Option<&str>,
    context_json: &str,
    supplied_public_key: Option<&[u8]>,
    supplied_signature: Option<&[u8]>,
    verifier_cb: Option<Bound<'py, PyAny>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<Bound<'py, PyAny>>,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    let wire_ctx: WireRequestAdmissionContext =
        serde_json::from_str(context_json).map_err(|err| {
            py_code_err(
                "request-shape-invalid",
                format!("invalid admission context JSON: {err}"),
            )
        })?;
    let crypto_status = parse_crypto_profile_status(wire_ctx.crypto_profile_status.as_deref())?;
    let profile_methods = parse_profile_methods(wire_ctx.profile_methods)?;
    let input_reports: BTreeMap<String, RequestInputReport> = wire_ctx
        .input_reports
        .into_iter()
        .map(|(k, v)| (k, RequestInputReport::Value(v)))
        .collect();

    let py_verifier = verifier_cb.map(|func| PySignatureVerifier { py, func });
    let py_custom_store = custom_replay_claim.map(|claim_fn| PyCustomReplayStore { py, claim_fn });

    let replay_store_ref: Option<&dyn RequestReplayStore> =
        if let Some(builtin) = builtin_replay_store {
            Some(&builtin.inner)
        } else if let Some(ref custom) = py_custom_store {
            Some(custom)
        } else {
            None
        };

    let ctx = RequestAdmissionContext {
        expected_audience: wire_ctx.expected_audience.into(),
        expected_issuer: wire_ctx.expected_issuer.into(),
        issued_fresh_values: wire_ctx
            .issued_fresh_values
            .into_iter()
            .map(Into::into)
            .collect(),
        now_utc: wire_ctx.now_utc,
        commit_now_utc: wire_ctx.commit_now_utc,
        profile_methods,
        input_reports,
        crypto_profile_status: crypto_status,
        accepted_suites: wire_ctx
            .accepted_suites
            .into_iter()
            .map(Into::into)
            .collect(),
        accepted_key_representations: wire_ctx
            .accepted_key_representations
            .into_iter()
            .map(Into::into)
            .collect(),
        verifier: py_verifier.as_ref().map(|v| v as &dyn SignatureVerifier),
        supplied_public_key: supplied_public_key.map(|b| b.to_vec()),
        supplied_signature: supplied_signature.map(|b| b.to_vec()),
        replay_store: replay_store_ref,
        max_fresh_value_seconds: wire_ctx.max_fresh_value_seconds,
        max_future_skew_seconds: wire_ctx.max_future_skew_seconds,
    };

    let admitted = match (raw_bytes, request_json) {
        (Some(raw), None) => admit_identity_evidence_request(raw, &ctx).map_err(py_evidence_err)?,
        (None, Some(json_str)) => {
            let val = parse_json_value(json_str, "request-wire-invalid")?;
            admit_identity_evidence_request_value(&val, &ctx).map_err(py_evidence_err)?
        }
        _ => {
            return Err(py_code_err(
                "request-wire-invalid",
                "internal admission dispatch error",
            ))
        }
    };
    admitted_request_to_py_tuple(py, admitted)
}

#[pyfunction]
#[pyo3(signature = (
    raw,
    context_json,
    supplied_public_key=None,
    supplied_signature=None,
    verifier=None,
    builtin_replay_store=None,
    custom_replay_claim=None
))]
#[allow(clippy::too_many_arguments)]
fn evidence_admit_identity_evidence_request<'py>(
    py: Python<'py>,
    raw: &[u8],
    context_json: &str,
    supplied_public_key: Option<&[u8]>,
    supplied_signature: Option<&[u8]>,
    verifier: Option<Bound<'py, PyAny>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<Bound<'py, PyAny>>,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    run_request_admission(
        py,
        Some(raw),
        None,
        context_json,
        supplied_public_key,
        supplied_signature,
        verifier,
        builtin_replay_store,
        custom_replay_claim,
    )
}

#[pyfunction]
#[pyo3(signature = (
    request_json,
    context_json,
    supplied_public_key=None,
    supplied_signature=None,
    verifier=None,
    builtin_replay_store=None,
    custom_replay_claim=None
))]
#[allow(clippy::too_many_arguments)]
fn evidence_admit_identity_evidence_request_value<'py>(
    py: Python<'py>,
    request_json: &str,
    context_json: &str,
    supplied_public_key: Option<&[u8]>,
    supplied_signature: Option<&[u8]>,
    verifier: Option<Bound<'py, PyAny>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<Bound<'py, PyAny>>,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    run_request_admission(
        py,
        None,
        Some(request_json),
        context_json,
        supplied_public_key,
        supplied_signature,
        verifier,
        builtin_replay_store,
        custom_replay_claim,
    )
}

// ============================================================================
// Live OS Observation & Identifiers (sysprims_proc::observation)
// ============================================================================

#[pyfunction]
#[pyo3(signature = (options_json=None))]
fn evidence_collect_host_identifier<'py>(
    py: Python<'py>,
    options_json: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>, String)> {
    let mut opts = HostCollectionOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireHostCollectionOptions = serde_json::from_str(text).map_err(|err| {
                py_code_err(
                    "invalid-options",
                    format!("invalid host collection options JSON: {err}"),
                )
            })?;
            if let Some(v) = wire.namespace {
                opts.namespace = v;
            }
            if let Some(v) = wire.host_subject_kind {
                opts.host_subject_kind = v;
            }
            if let Some(v) = wire.probe_dmi_product_uuid {
                opts.probe_dmi_product_uuid = v;
            }
            if let Some(v) = wire.observed_at {
                opts.observed_at = Some(v);
            }
            if let Some(v) = wire.report_id {
                opts.report_id = v;
            }
            if let Some(v) = wire.producer_revision {
                opts.producer_revision = v;
            }
            if let Some(v) = wire.root_dir {
                opts.root_dir = Some(PathBuf::from(v));
            }
        }
    }

    let collected = py
        .detach(|| collect_host_identifier(&opts))
        .map_err(py_host_err)?;
    let canonical_report = collected.to_canonical_report_bytes().map_err(py_host_err)?;
    let canonical_payload = collected
        .to_canonical_payload_bytes()
        .map_err(py_host_err)?;
    let composite_uuid_v8 = collected
        .composite_uuid_v8()
        .map_err(|err| py_code_err(err.as_str(), err.as_str()))?;
    let report_digest =
        sysprims_evidence::canonical_sha256_value(&collected.report).map_err(py_wire_err)?;
    let payload_digest =
        sysprims_evidence::canonical_sha256_value(&collected.payload).map_err(py_wire_err)?;

    let body = json!({
        "report": collected.report,
        "payload": collected.payload,
        "report_digest": report_digest,
        "payload_digest": payload_digest,
        "composite": collected.composite,
        "composite_uuid_v8": composite_uuid_v8,
    });
    let body_json = serde_json::to_string(&body).map_err(|err| {
        py_code_err(
            "internal",
            format!("failed to serialize host evidence: {err}"),
        )
    })?;
    Ok((
        PyBytes::new(py, &canonical_report),
        PyBytes::new(py, &canonical_payload),
        body_json,
    ))
}

fn extract_strict_pid(pid: &Bound<'_, PyAny>) -> PyResult<u32> {
    if pid.is_instance_of::<PyBool>() {
        return Err(py_code_err("invalid-pid", "pid must be an int, not bool"));
    }
    let val: i128 = pid
        .extract()
        .map_err(|_| py_code_err("invalid-pid", "pid must be an integer"))?;
    if val < 1 || val > i128::from(i32::MAX) {
        return Err(py_code_err(
            "invalid-pid",
            format!("pid must be between 1 and {} (got {val})", i32::MAX),
        ));
    }
    Ok(val as u32)
}

#[pyfunction]
#[pyo3(signature = (pid, options_json=None))]
fn evidence_collect_process_identifier<'py>(
    py: Python<'py>,
    pid: &Bound<'_, PyAny>,
    options_json: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>, String)> {
    let pid_u32 = extract_strict_pid(pid)?;
    let mut opts = ProcessCollectionOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireProcessCollectionOptions = serde_json::from_str(text).map_err(|err| {
                py_code_err(
                    "invalid-options",
                    format!("invalid process collection options JSON: {err}"),
                )
            })?;
            if let Some(v) = wire.namespace {
                opts.namespace = v;
            }
            if let Some(v) = wire.host_namespace {
                opts.host_namespace = v;
            }
            if let Some(v) = wire.observed_at {
                opts.observed_at = Some(v);
            }
            if let Some(v) = wire.report_id {
                opts.report_id = v;
            }
            if let Some(v) = wire.producer_revision {
                opts.producer_revision = v;
            }
        }
    }

    let collected = py
        .detach(|| collect_process_identifier(pid_u32, &opts))
        .map_err(py_process_err)?;
    let canonical_report = collected.canonical_report_bytes().map_err(py_process_err)?;
    let canonical_payload = collected
        .canonical_payload_bytes()
        .map_err(py_process_err)?;
    let uuid_v8 = collected.uuid_v8().map_err(py_process_err)?;
    let report_digest =
        sysprims_evidence::canonical_sha256_value(&collected.report).map_err(py_wire_err)?;
    let payload_digest =
        sysprims_evidence::canonical_sha256_value(&collected.payload).map_err(py_wire_err)?;

    let body = json!({
        "identifier": collected.identifier,
        "host_scope": collected.host_scope,
        "report": collected.report,
        "payload": collected.payload,
        "report_digest": report_digest,
        "payload_digest": payload_digest,
        "uuid_v8": uuid_v8,
    });
    let body_json = serde_json::to_string(&body).map_err(|err| {
        py_code_err(
            "internal",
            format!("failed to serialize process evidence: {err}"),
        )
    })?;
    Ok((
        PyBytes::new(py, &canonical_report),
        PyBytes::new(py, &canonical_payload),
        body_json,
    ))
}

#[pyfunction]
#[pyo3(signature = (pid, host_scope_json, options_json=None))]
fn evidence_observe_process(
    py: Python<'_>,
    pid: &Bound<'_, PyAny>,
    host_scope_json: &str,
    options_json: Option<&str>,
) -> PyResult<String> {
    let pid_u32 = extract_strict_pid(pid)?;
    let host_scope: HostScope = serde_json::from_str(host_scope_json).map_err(|err| {
        py_code_err(
            "invalid-host-scope",
            format!("invalid host_scope JSON: {err}"),
        )
    })?;
    let mut opts = ObservationOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireObservationOptions = serde_json::from_str(text).map_err(|err| {
                py_code_err(
                    "invalid-options",
                    format!("invalid observation options JSON: {err}"),
                )
            })?;
            if let Some(v) = wire.subject_ref {
                opts.subject_ref = v;
            }
            if let Some(v) = wire.observed_at {
                opts.observed_at = Some(v);
            }
            if let Some(v) = wire.probe_security_principal {
                opts.probe_security_principal = v;
            }
            if let Some(v) = wire.include_namespace_context_digest {
                opts.include_namespace_context_digest = v;
            }
            if let Some(v) = wire.include_executable_digest {
                opts.include_executable_digest = v;
            }
            if let Some(v) = wire.include_arguments_digest {
                opts.include_arguments_digest = v;
            }
            if let Some(v) = wire.include_security_context_digest {
                opts.include_security_context_digest = v;
            }
        }
    }

    let obs = py
        .detach(|| observe_process(pid_u32, &host_scope, &opts))
        .map_err(py_collector_err)?;
    serde_json::to_string(&obs).map_err(|err| {
        py_code_err(
            "internal",
            format!("failed to serialize observation: {err}"),
        )
    })
}

#[pyfunction]
#[pyo3(signature = (observation_json, metadata_json=None))]
fn evidence_build_observation_report<'py>(
    py: Python<'py>,
    observation_json: &str,
    metadata_json: Option<&str>,
) -> PyResult<(Bound<'py, PyBytes>, String, String)> {
    let obs = parse_json_value(observation_json, "invalid-observation")?;
    let mut meta = ReportMetadata::default();
    if let Some(text) = metadata_json {
        if !text.trim().is_empty() {
            let wire: WireReportMetadata = serde_json::from_str(text).map_err(|err| {
                py_code_err(
                    "invalid-metadata",
                    format!("invalid report metadata JSON: {err}"),
                )
            })?;
            if let Some(v) = wire.report_id {
                meta.report_id = v;
            }
            if let Some(v) = wire.created_at {
                meta.created_at = Some(v);
            }
            if let Some(v) = wire.producer_name {
                meta.producer_name = v;
            }
            if let Some(v) = wire.producer_revision {
                meta.producer_revision = v;
            }
            if let Some(v) = wire.host_subject_id {
                meta.host_subject_id = v;
            }
            if let Some(v) = wire.evidence_id {
                meta.evidence_id = v;
            }
            if let Some(v) = wire.source {
                meta.source = v;
            }
            if let Some(v) = wire.collector {
                meta.collector = v;
            }
            if let Some(cap) = wire.exit_handle_capability {
                meta.exit_handle_capability = Some(CapabilityProbe {
                    provider: cap.provider,
                    status: cap.status,
                    reason: cap.reason,
                });
            }
        }
    }
    let wire = build_observation_report(&obs, &meta).map_err(py_collector_err)?;
    wire_to_py_tuple(py, wire)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("RawEvidenceError", m.py().get_type::<RawEvidenceError>())?;
    m.add_class::<RawInMemoryReplayStore>()?;

    m.add_function(wrap_pyfunction!(evidence_admit_report_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_admit_and_validate_report, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_compare_host_identifiers, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_compare_native_observations, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_admit_request_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_validate_request_shape, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_is_valid_fresh_value_token, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_compute_public_key_digest, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_compute_request_digest, m)?)?;
    m.add_function(wrap_pyfunction!(
        evidence_build_possession_proof_transcript,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(
        evidence_build_identity_evidence_request,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(
        evidence_admit_identity_evidence_request,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(
        evidence_admit_identity_evidence_request_value,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(evidence_collect_host_identifier, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_collect_process_identifier, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_observe_process, m)?)?;
    m.add_function(wrap_pyfunction!(evidence_build_observation_report, m)?)?;

    m.add("IDENTITY_EVIDENCE_CONTRACT", IDENTITY_EVIDENCE_CONTRACT)?;
    m.add(
        "IDENTITY_EVIDENCE_REQUEST_CONTRACT",
        IDENTITY_EVIDENCE_REQUEST_CONTRACT,
    )?;
    m.add(
        "IDENTITY_EVIDENCE_REQUEST_PROFILE_ID",
        IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
    )?;
    m.add(
        "IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION",
        IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION,
    )?;
    m.add(
        "IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION",
        IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION,
    )?;
    m.add(
        "IDENTITY_EVIDENCE_REQUEST_README_REVISION",
        IDENTITY_EVIDENCE_REQUEST_README_REVISION,
    )?;
    m.add("REQUEST_TRANSCRIPT_DOMAIN", REQUEST_TRANSCRIPT_DOMAIN)?;
    m.add("PUBLIC_KEY_DIGEST_DOMAIN", PUBLIC_KEY_DIGEST_DOMAIN)?;
    m.add("EVIDENCE_CORPUS_DIGEST", CORPUS_DIGEST)?;
    m.add("MAX_REPORT_BYTES", MAX_REPORT_BYTES)?;
    m.add("MAX_CANONICAL_BYTES", MAX_CANONICAL_BYTES)?;
    m.add("MAX_JSON_DEPTH", MAX_JSON_DEPTH)?;
    m.add("MAX_REQUEST_BYTES", MAX_REQUEST_BYTES)?;
    m.add("MAX_REQUEST_JSON_DEPTH", MAX_REQUEST_JSON_DEPTH)?;
    m.add("MAX_FRESH_VALUE_SECONDS", MAX_FRESH_VALUE_SECONDS)?;
    m.add("MAX_FUTURE_SKEW_SECONDS", MAX_FUTURE_SKEW_SECONDS)?;
    Ok(())
}
