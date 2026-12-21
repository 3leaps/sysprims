// SPDX-License-Identifier: MIT OR Apache-2.0

//! Node-API bindings for `sysprims-evidence` and live `sysprims_proc::observation`
//! collectors (`host-identifier:v0`, `process-identifier:v0`,
//! `native-process-observation:v0`, `identity-evidence/v0`, and
//! `identity-evidence-request/v0`).
//!
//! Security and callback invariants:
//! - Caller-supplied `verifier` and custom `replay_store` callbacks execute
//!   synchronously on freshly allocated owned `Buffer` copies with zero Rust
//!   locks held across callbacks; any exception or invalid return fails closed
//!   (`proof-verifier-unavailable` / `request-replay-store-unavailable`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use napi::bindgen_prelude::{Buffer, FnArgs, Function};
use napi_derive::napi;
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

#[napi(object)]
pub struct SysprimsEvidenceResult {
    pub ok: bool,
    pub data_json: Option<String>,
    pub canonical_bytes: Option<Buffer>,
    pub canonical_payload_bytes: Option<Buffer>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

fn ok_json(data_json: String) -> SysprimsEvidenceResult {
    SysprimsEvidenceResult {
        ok: true,
        data_json: Some(data_json),
        canonical_bytes: None,
        canonical_payload_bytes: None,
        error_code: None,
        error_message: None,
    }
}

fn ok_wire(wire: AdmittedWire) -> SysprimsEvidenceResult {
    let body = json!({
        "digest": wire.digest,
        "value": wire.value,
    });
    match serde_json::to_string(&body) {
        Ok(data_json) => SysprimsEvidenceResult {
            ok: true,
            data_json: Some(data_json),
            canonical_bytes: Some(Buffer::from(wire.canonical_bytes)),
            canonical_payload_bytes: None,
            error_code: None,
            error_message: None,
        },
        Err(err) => err_result(
            "internal",
            format!("failed to serialize wire result: {err}"),
        ),
    }
}

fn ok_admitted_request(admitted: AdmittedRequest) -> SysprimsEvidenceResult {
    let body = json!({
        "envelope_digest": admitted.envelope_digest,
        "request_digest": admitted.request_digest,
        "request_id": admitted.request_id,
        "report_id": admitted.report_id,
        "report_digest": admitted.report_digest,
        "session_key_mode": admitted.session_key_mode.as_str(),
        "value": admitted.value,
    });
    match serde_json::to_string(&body) {
        Ok(data_json) => SysprimsEvidenceResult {
            ok: true,
            data_json: Some(data_json),
            canonical_bytes: Some(Buffer::from(admitted.canonical_bytes)),
            canonical_payload_bytes: None,
            error_code: None,
            error_message: None,
        },
        Err(err) => err_result(
            "internal",
            format!("failed to serialize admitted request: {err}"),
        ),
    }
}

fn err_result(code: impl Into<String>, message: impl Into<String>) -> SysprimsEvidenceResult {
    SysprimsEvidenceResult {
        ok: false,
        data_json: None,
        canonical_bytes: None,
        canonical_payload_bytes: None,
        error_code: Some(code.into()),
        error_message: Some(message.into()),
    }
}

fn err_evidence(err: EvidenceError) -> SysprimsEvidenceResult {
    err_result(err.code.clone(), err.to_string())
}

fn err_wire(err: WireRefusal) -> SysprimsEvidenceResult {
    err_result(err.code.clone(), err.code)
}

fn err_host(err: HostCollectionError) -> SysprimsEvidenceResult {
    let code = match &err {
        HostCollectionError::InvalidNamespace(_) => "invalid-namespace",
        HostCollectionError::InvalidHostSubjectKind(_) => "invalid-host-subject-kind",
        HostCollectionError::InvalidObservedAt => "invalid-observed-at",
        HostCollectionError::InvalidProducerRevision => "invalid-producer-revision",
        HostCollectionError::ContractViolation(_) => "contract-violation",
        HostCollectionError::CanonicalizationFailed(_) => "canonicalization-failed",
    };
    err_result(code, err.to_string())
}

fn err_process(err: ProcessCollectionError) -> SysprimsEvidenceResult {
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
    err_result(code, err.to_string())
}

fn err_collector(err: CollectorRefusal) -> SysprimsEvidenceResult {
    err_result(err.code.clone(), err.to_string())
}

/// Thread-safe Rust-backed atomic dual-key replay store for `identity-evidence-request/v0`.
#[napi]
pub struct RawInMemoryReplayStore {
    inner: InMemoryReplayStore,
}

#[napi]
impl RawInMemoryReplayStore {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: InMemoryReplayStore::new(),
        }
    }
}

impl Default for RawInMemoryReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

type JsVerifierFn<'env> = Function<'env, FnArgs<(String, String, Buffer, Buffer, Buffer)>, String>;
type JsReplayClaimFn<'env> = Function<'env, FnArgs<(String, String, String, i64, i64)>, String>;

struct JsSignatureVerifier<'a, 'env> {
    func: &'a JsVerifierFn<'env>,
}

impl SignatureVerifier for JsSignatureVerifier<'_, '_> {
    fn verify(
        &self,
        suite: &ProfileRef,
        key_representation: &ProfileRef,
        public_key_bytes: &[u8],
        transcript_bytes: &[u8],
        signature_bytes: &[u8],
    ) -> SignatureVerifyResult {
        let Ok(suite_json) = serde_json::to_string(suite) else {
            return SignatureVerifyResult::Unavailable;
        };
        let Ok(key_rep_json) = serde_json::to_string(key_representation) else {
            return SignatureVerifyResult::Unavailable;
        };
        // Pass freshly allocated owned Buffer copies so JS callbacks cannot alias Rust slices.
        let pk_buf = Buffer::from(public_key_bytes.to_vec());
        let tr_buf = Buffer::from(transcript_bytes.to_vec());
        let sig_buf = Buffer::from(signature_bytes.to_vec());

        let Ok(verdict) = self.func.call(FnArgs::from((
            suite_json,
            key_rep_json,
            pk_buf,
            tr_buf,
            sig_buf,
        ))) else {
            return SignatureVerifyResult::Unavailable;
        };
        match verdict.as_str() {
            "valid" => SignatureVerifyResult::Valid,
            "invalid" => SignatureVerifyResult::Invalid,
            _ => SignatureVerifyResult::Unavailable,
        }
    }
}

struct JsCustomReplayStore<'a, 'env> {
    claim_fn: &'a JsReplayClaimFn<'env>,
}

impl RequestReplayStore for JsCustomReplayStore<'_, '_> {
    fn atomic_claim(
        &self,
        issuer: &Principal,
        fresh_value: &str,
        request_id: &str,
        expires_at_unix: i64,
        commit_now_unix: i64,
    ) -> ReplayClaimOutcome {
        let Ok(issuer_json) = serde_json::to_string(issuer) else {
            return ReplayClaimOutcome::Unavailable;
        };
        let Ok(outcome) = self.claim_fn.call(FnArgs::from((
            issuer_json,
            fresh_value.to_string(),
            request_id.to_string(),
            expires_at_unix,
            commit_now_unix,
        ))) else {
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

fn validate_pid_f64(pid: f64) -> Result<u32, String> {
    if !pid.is_finite() || pid.fract() != 0.0 || pid < 1.0 || pid > f64::from(i32::MAX) {
        return Err(format!("pid must be an integer between 1 and {}", i32::MAX));
    }
    Ok(pid as u32)
}

#[napi]
pub fn sysprims_evidence_constants() -> String {
    json!({
        "IDENTITY_EVIDENCE_CONTRACT": IDENTITY_EVIDENCE_CONTRACT,
        "IDENTITY_EVIDENCE_REQUEST_CONTRACT": IDENTITY_EVIDENCE_REQUEST_CONTRACT,
        "IDENTITY_EVIDENCE_REQUEST_PROFILE_ID": IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
        "IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION": IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION,
        "IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION": IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION,
        "IDENTITY_EVIDENCE_REQUEST_README_REVISION": IDENTITY_EVIDENCE_REQUEST_README_REVISION,
        "REQUEST_TRANSCRIPT_DOMAIN": REQUEST_TRANSCRIPT_DOMAIN,
        "PUBLIC_KEY_DIGEST_DOMAIN": PUBLIC_KEY_DIGEST_DOMAIN,
        "EVIDENCE_CORPUS_DIGEST": CORPUS_DIGEST,
        "MAX_REPORT_BYTES": MAX_REPORT_BYTES,
        "MAX_CANONICAL_BYTES": MAX_CANONICAL_BYTES,
        "MAX_JSON_DEPTH": MAX_JSON_DEPTH,
        "MAX_REQUEST_BYTES": MAX_REQUEST_BYTES,
        "MAX_REQUEST_JSON_DEPTH": MAX_REQUEST_JSON_DEPTH,
        "MAX_FRESH_VALUE_SECONDS": MAX_FRESH_VALUE_SECONDS,
        "MAX_FUTURE_SKEW_SECONDS": MAX_FUTURE_SKEW_SECONDS,
    })
    .to_string()
}

// ============================================================================
// Portable Evidence & Report Admission
// ============================================================================

#[napi]
pub fn sysprims_evidence_admit_report_bytes(raw: Buffer) -> SysprimsEvidenceResult {
    match admit_report_bytes(raw.as_ref()) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_wire(err),
    }
}

#[napi]
pub fn sysprims_evidence_admit_and_validate_report(
    raw: Buffer,
    input_reports_json: Option<String>,
) -> SysprimsEvidenceResult {
    let inputs: Option<BTreeMap<String, Value>> = match input_reports_json {
        Some(text) if !text.trim().is_empty() => match serde_json::from_str(&text) {
            Ok(v) => Some(v),
            Err(err) => {
                return err_result("invalid_json", format!("invalid input_reports JSON: {err}"))
            }
        },
        _ => None,
    };
    match admit_and_validate_report(raw.as_ref(), inputs.as_ref()) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_compare_host_identifiers(
    left_json: String,
    right_json: String,
    policy_json: Option<String>,
) -> SysprimsEvidenceResult {
    let left: HostCompareSide = match serde_json::from_str(&left_json) {
        Ok(v) => v,
        Err(err) => return err_result("invalid-payload", format!("invalid left side JSON: {err}")),
    };
    let right: HostCompareSide = match serde_json::from_str(&right_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result("invalid-payload", format!("invalid right side JSON: {err}"))
        }
    };
    let policy: HostComparePolicy = match policy_json {
        Some(text) if !text.trim().is_empty() => match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(err) => {
                return err_result(
                    "invalid-evaluation-policy",
                    format!("invalid policy JSON: {err}"),
                )
            }
        },
        _ => HostComparePolicy::default(),
    };
    let verdict = compare_host_identifiers(&left, &right, &policy);
    let out = WireHostCompareVerdict {
        outcome: verdict.outcome.as_str(),
        code: verdict.code.as_str(),
        qualified: verdict.qualified_slug(),
    };
    match serde_json::to_string(&out) {
        Ok(json_str) => ok_json(json_str),
        Err(err) => err_result("internal", format!("failed to serialize verdict: {err}")),
    }
}

#[napi]
pub fn sysprims_evidence_compare_native_observations(
    baseline_json: String,
    candidate_json: String,
    policy_json: String,
    accepted_profile_json: Option<String>,
) -> SysprimsEvidenceResult {
    let baseline: Value = match serde_json::from_str(&baseline_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "invalid-observation",
                format!("invalid baseline JSON: {err}"),
            )
        }
    };
    let candidate: Value = match serde_json::from_str(&candidate_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "invalid-observation",
                format!("invalid candidate JSON: {err}"),
            )
        }
    };
    let policy: Value = match serde_json::from_str(&policy_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "invalid-evaluation-policy",
                format!("invalid policy JSON: {err}"),
            )
        }
    };
    let profile: ProfileRef = match accepted_profile_json {
        Some(text) if !text.trim().is_empty() => {
            match serde_json::from_str::<WireProfileRef>(&text) {
                Ok(w) => w.into(),
                Err(err) => {
                    return err_result(
                        "invalid-evaluation-policy",
                        format!("invalid accepted_profile JSON: {err}"),
                    )
                }
            }
        }
        _ => accepted_observation_profile(),
    };
    let outcome = compare_native_observations_json(&baseline, &candidate, &policy, &profile);
    ok_json(json!(outcome.as_code()).to_string())
}

// ============================================================================
// identity-evidence-request/v0
// ============================================================================

#[napi]
pub fn sysprims_evidence_admit_request_bytes(raw: Buffer) -> SysprimsEvidenceResult {
    match admit_request_bytes(raw.as_ref()) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_validate_request_shape(request_json: String) -> SysprimsEvidenceResult {
    let val: Value = match serde_json::from_str(&request_json) {
        Ok(v) => v,
        Err(err) => return err_result("request-wire-invalid", format!("invalid JSON: {err}")),
    };
    match validate_request_shape(&val) {
        Ok(()) => ok_json("true".to_string()),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_is_valid_fresh_value_token(value: String) -> bool {
    is_valid_fresh_value_token(&value)
}

#[napi]
pub fn sysprims_evidence_compute_public_key_digest(
    rep_profile_id: String,
    canonical_pubkey_bytes: Buffer,
) -> SysprimsEvidenceResult {
    match compute_public_key_digest(&rep_profile_id, canonical_pubkey_bytes.as_ref()) {
        Ok(digest) => ok_json(json!(digest).to_string()),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_compute_request_digest(request_json: String) -> SysprimsEvidenceResult {
    let val: Value = match serde_json::from_str(&request_json) {
        Ok(v) => v,
        Err(err) => return err_result("request-wire-invalid", format!("invalid JSON: {err}")),
    };
    match compute_request_digest(&val) {
        Ok(digest) => ok_json(json!(digest).to_string()),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_build_possession_proof_transcript(
    request_json: String,
) -> SysprimsEvidenceResult {
    let val: Value = match serde_json::from_str(&request_json) {
        Ok(v) => v,
        Err(err) => return err_result("request-wire-invalid", format!("invalid JSON: {err}")),
    };
    match build_possession_proof_transcript(&val) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_evidence(err),
    }
}

#[napi]
pub fn sysprims_evidence_build_identity_evidence_request(
    input_json: String,
) -> SysprimsEvidenceResult {
    let wire_in: WireRequestBuildInput = match serde_json::from_str(&input_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "request-shape-invalid",
                format!("invalid request build input JSON: {err}"),
            )
        }
    };
    let mode = match wire_in.session_key_mode.as_str() {
        "present" => SessionKeyBindingMode::Present,
        "deferred" => SessionKeyBindingMode::Deferred,
        "not-possible" => SessionKeyBindingMode::NotPossible,
        other => {
            return err_result(
                "request-bindings-mismatch",
                format!("unsupported session_key_mode: {other}"),
            )
        }
    };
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
    match build_identity_evidence_request(&input) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_evidence(err),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_request_admission<'env>(
    raw_bytes: Option<&[u8]>,
    request_json: Option<&str>,
    context_json: &str,
    supplied_public_key: Option<Buffer>,
    supplied_signature: Option<Buffer>,
    verifier: Option<JsVerifierFn<'env>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<JsReplayClaimFn<'env>>,
) -> SysprimsEvidenceResult {
    let wire_ctx: WireRequestAdmissionContext = match serde_json::from_str(context_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "request-shape-invalid",
                format!("invalid admission context JSON: {err}"),
            )
        }
    };
    let crypto_status = match wire_ctx
        .crypto_profile_status
        .as_deref()
        .unwrap_or("not-selected")
    {
        "not-selected" => CryptoProfileStatus::NotSelected,
        "selected" => CryptoProfileStatus::Selected,
        other => {
            return err_result(
                "request-shape-invalid",
                format!("invalid crypto_profile_status: {other}"),
            )
        }
    };
    let mut profile_methods = BTreeMap::new();
    for (k, method) in wire_ctx.profile_methods {
        let Some((id, revision)) = k.rsplit_once('@') else {
            return err_result(
                "request-evidence-invalid",
                format!("profile_methods key must be '<id>@<revision>', got: {k}"),
            );
        };
        profile_methods.insert(ProfileRef::new(id, revision), method);
    }
    let input_reports: BTreeMap<String, RequestInputReport> = wire_ctx
        .input_reports
        .into_iter()
        .map(|(k, v)| (k, RequestInputReport::Value(v)))
        .collect();

    let js_verifier = verifier.as_ref().map(|func| JsSignatureVerifier { func });
    let js_custom_store = custom_replay_claim
        .as_ref()
        .map(|claim_fn| JsCustomReplayStore { claim_fn });

    let replay_store_ref: Option<&dyn RequestReplayStore> =
        if let Some(builtin) = builtin_replay_store {
            Some(&builtin.inner)
        } else if let Some(ref custom) = js_custom_store {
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
        verifier: js_verifier.as_ref().map(|v| v as &dyn SignatureVerifier),
        supplied_public_key: supplied_public_key.map(|b| b.as_ref().to_vec()),
        supplied_signature: supplied_signature.map(|b| b.as_ref().to_vec()),
        replay_store: replay_store_ref,
        max_fresh_value_seconds: wire_ctx.max_fresh_value_seconds,
        max_future_skew_seconds: wire_ctx.max_future_skew_seconds,
    };

    let res = match (raw_bytes, request_json) {
        (Some(raw), None) => admit_identity_evidence_request(raw, &ctx),
        (None, Some(json_str)) => match serde_json::from_str::<Value>(json_str) {
            Ok(val) => admit_identity_evidence_request_value(&val, &ctx),
            Err(err) => return err_result("request-wire-invalid", format!("invalid JSON: {err}")),
        },
        _ => return err_result("request-wire-invalid", "internal admission dispatch error"),
    };
    match res {
        Ok(admitted) => ok_admitted_request(admitted),
        Err(err) => err_evidence(err),
    }
}

#[napi]
#[allow(clippy::too_many_arguments)]
pub fn sysprims_evidence_admit_identity_evidence_request<'env>(
    raw: Buffer,
    context_json: String,
    supplied_public_key: Option<Buffer>,
    supplied_signature: Option<Buffer>,
    verifier: Option<JsVerifierFn<'env>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<JsReplayClaimFn<'env>>,
) -> SysprimsEvidenceResult {
    run_request_admission(
        Some(raw.as_ref()),
        None,
        &context_json,
        supplied_public_key,
        supplied_signature,
        verifier,
        builtin_replay_store,
        custom_replay_claim,
    )
}

#[napi]
#[allow(clippy::too_many_arguments)]
pub fn sysprims_evidence_admit_identity_evidence_request_value<'env>(
    request_json: String,
    context_json: String,
    supplied_public_key: Option<Buffer>,
    supplied_signature: Option<Buffer>,
    verifier: Option<JsVerifierFn<'env>>,
    builtin_replay_store: Option<&RawInMemoryReplayStore>,
    custom_replay_claim: Option<JsReplayClaimFn<'env>>,
) -> SysprimsEvidenceResult {
    run_request_admission(
        None,
        Some(&request_json),
        &context_json,
        supplied_public_key,
        supplied_signature,
        verifier,
        builtin_replay_store,
        custom_replay_claim,
    )
}

// ============================================================================
// Live OS Observation & Identifiers
// ============================================================================

#[napi]
pub fn sysprims_evidence_collect_host_identifier(
    options_json: Option<String>,
) -> SysprimsEvidenceResult {
    let mut opts = HostCollectionOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireHostCollectionOptions = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(err) => {
                    return err_result(
                        "invalid-options",
                        format!("invalid host collection options JSON: {err}"),
                    )
                }
            };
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

    let collected = match collect_host_identifier(&opts) {
        Ok(c) => c,
        Err(err) => return err_host(err),
    };
    let canonical_report = match collected.to_canonical_report_bytes() {
        Ok(b) => b,
        Err(err) => return err_host(err),
    };
    let canonical_payload = match collected.to_canonical_payload_bytes() {
        Ok(b) => b,
        Err(err) => return err_host(err),
    };
    let composite_uuid_v8 = match collected.composite_uuid_v8() {
        Ok(u) => u,
        Err(err) => return err_result(err.as_str(), err.as_str()),
    };
    let report_digest = match sysprims_evidence::canonical_sha256_value(&collected.report) {
        Ok(d) => d,
        Err(err) => return err_wire(err),
    };
    let payload_digest = match sysprims_evidence::canonical_sha256_value(&collected.payload) {
        Ok(d) => d,
        Err(err) => return err_wire(err),
    };

    let body = json!({
        "report": collected.report,
        "payload": collected.payload,
        "report_digest": report_digest,
        "payload_digest": payload_digest,
        "composite": collected.composite,
        "composite_uuid_v8": composite_uuid_v8,
    });
    match serde_json::to_string(&body) {
        Ok(data_json) => SysprimsEvidenceResult {
            ok: true,
            data_json: Some(data_json),
            canonical_bytes: Some(Buffer::from(canonical_report)),
            canonical_payload_bytes: Some(Buffer::from(canonical_payload)),
            error_code: None,
            error_message: None,
        },
        Err(err) => err_result(
            "internal",
            format!("failed to serialize host evidence: {err}"),
        ),
    }
}

#[napi]
pub fn sysprims_evidence_collect_process_identifier(
    pid: f64,
    options_json: Option<String>,
) -> SysprimsEvidenceResult {
    let pid_u32 = match validate_pid_f64(pid) {
        Ok(v) => v,
        Err(msg) => return err_result("invalid-pid", msg),
    };
    let mut opts = ProcessCollectionOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireProcessCollectionOptions = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(err) => {
                    return err_result(
                        "invalid-options",
                        format!("invalid process collection options JSON: {err}"),
                    )
                }
            };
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

    let collected = match collect_process_identifier(pid_u32, &opts) {
        Ok(c) => c,
        Err(err) => return err_process(err),
    };
    let canonical_report = match collected.canonical_report_bytes() {
        Ok(b) => b,
        Err(err) => return err_process(err),
    };
    let canonical_payload = match collected.canonical_payload_bytes() {
        Ok(b) => b,
        Err(err) => return err_process(err),
    };
    let uuid_v8 = match collected.uuid_v8() {
        Ok(u) => u,
        Err(err) => return err_process(err),
    };
    let report_digest = match sysprims_evidence::canonical_sha256_value(&collected.report) {
        Ok(d) => d,
        Err(err) => return err_wire(err),
    };
    let payload_digest = match sysprims_evidence::canonical_sha256_value(&collected.payload) {
        Ok(d) => d,
        Err(err) => return err_wire(err),
    };

    let body = json!({
        "identifier": collected.identifier,
        "host_scope": collected.host_scope,
        "report": collected.report,
        "payload": collected.payload,
        "report_digest": report_digest,
        "payload_digest": payload_digest,
        "uuid_v8": uuid_v8,
    });
    match serde_json::to_string(&body) {
        Ok(data_json) => SysprimsEvidenceResult {
            ok: true,
            data_json: Some(data_json),
            canonical_bytes: Some(Buffer::from(canonical_report)),
            canonical_payload_bytes: Some(Buffer::from(canonical_payload)),
            error_code: None,
            error_message: None,
        },
        Err(err) => err_result(
            "internal",
            format!("failed to serialize process evidence: {err}"),
        ),
    }
}

#[napi]
pub fn sysprims_evidence_observe_process(
    pid: f64,
    host_scope_json: String,
    options_json: Option<String>,
) -> SysprimsEvidenceResult {
    let pid_u32 = match validate_pid_f64(pid) {
        Ok(v) => v,
        Err(msg) => return err_result("invalid-pid", msg),
    };
    let host_scope: HostScope = match serde_json::from_str(&host_scope_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "invalid-host-scope",
                format!("invalid host_scope JSON: {err}"),
            )
        }
    };
    let mut opts = ObservationOptions::default();
    if let Some(text) = options_json {
        if !text.trim().is_empty() {
            let wire: WireObservationOptions = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(err) => {
                    return err_result(
                        "invalid-options",
                        format!("invalid observation options JSON: {err}"),
                    )
                }
            };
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
    match observe_process(pid_u32, &host_scope, &opts) {
        Ok(obs) => match serde_json::to_string(&obs) {
            Ok(data_json) => ok_json(data_json),
            Err(err) => err_result(
                "internal",
                format!("failed to serialize observation: {err}"),
            ),
        },
        Err(err) => err_collector(err),
    }
}

#[napi]
pub fn sysprims_evidence_build_observation_report(
    observation_json: String,
    metadata_json: Option<String>,
) -> SysprimsEvidenceResult {
    let obs: Value = match serde_json::from_str(&observation_json) {
        Ok(v) => v,
        Err(err) => {
            return err_result(
                "invalid-observation",
                format!("invalid observation JSON: {err}"),
            )
        }
    };
    let mut meta = ReportMetadata::default();
    if let Some(text) = metadata_json {
        if !text.trim().is_empty() {
            let wire: WireReportMetadata = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(err) => {
                    return err_result(
                        "invalid-metadata",
                        format!("invalid report metadata JSON: {err}"),
                    )
                }
            };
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
    match build_observation_report(&obs, &meta) {
        Ok(wire) => ok_wire(wire),
        Err(err) => err_collector(err),
    }
}
