// SPDX-License-Identifier: MIT OR Apache-2.0

//! Portable `identity-evidence-request/v0` envelope admission, canonical
//! transcript framing, domain-separated public-key digest derivation, and
//! fail-closed atomic replay commit over RFC 8785 canonical JSON.
//!
//! This module introduces no asymmetric cryptographic dependencies. When a
//! concrete proof suite is selected, callers supply a synchronous
//! [`SignatureVerifier`] implementation; when `crypto_profile_status` is
//! [`CryptoProfileStatus::NotSelected`] (the default per `profile.json`),
//! requests declaring `bindings.session_key == "present"` are refused with
//! `request-session-key-unsupported`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::sync::Mutex;

use canonprims_core::{DigestAlg, Limits};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::report::{necessary_conditions, validate_report_shape, MAX_PROVENANCE_DEPTH};
use crate::wire::{
    admit_report_bytes, canonical_sha256_value, to_canonical_json_bytes, AdmittedWire,
    MAX_CANONICAL_BYTES, MAX_JSON_DEPTH, MAX_REPORT_BYTES,
};
use crate::{
    is_local_id, is_nonempty_512, is_principal_obj, is_sha256_digest, json_equal,
    parse_strict_utc_unix, EvidenceError, ProfileRef,
};

/// Closed contract identifier for `identity-evidence-request/v0` envelopes.
pub const IDENTITY_EVIDENCE_REQUEST_CONTRACT: &str = "identity-evidence-request/v0";

/// Pinned profile identifier for `identity-evidence-request/v0`.
pub const IDENTITY_EVIDENCE_REQUEST_PROFILE_ID: &str = "urn:3leaps:identity-evidence-request:v0";

/// Pinned SHA-256 revision of `schemas/identity-evidence-request/v0/request.schema.json`.
pub const IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION: &str =
    "sha256:2dd2539d8f9aeaa3c97ed7c784fadc297d885f9cc02f4e28d32c19f3cd981746";

/// Pinned SHA-256 revision of `docs/standards/identity-evidence-request-contract.md`.
pub const IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION: &str =
    "sha256:89c2bde8c830a2d22ea1275452f06b822ae6cfbf886097991cc3d734c810921a";

/// Pinned SHA-256 revision of `schemas/identity-evidence-request/v0/README.md`.
pub const IDENTITY_EVIDENCE_REQUEST_README_REVISION: &str =
    "sha256:5bf01b156a2d87ce1384f4ed34985684e76852f0865701d1d05da3414706ee50";

/// Dedicated request-only possession-proof transcript domain tag.
pub const REQUEST_TRANSCRIPT_DOMAIN: &str = "3leaps.identity-evidence-request.possession-proof.v0";

/// Domain separation prefix for `session_key.public_key_digest`.
pub const PUBLIC_KEY_DIGEST_DOMAIN: &str = "3leaps-public-key-digest-v0";

/// Maximum outer `identity-evidence-request/v0` envelope size (`320 KiB`).
pub const MAX_REQUEST_BYTES: usize = 327_680;

/// Maximum outer JSON container nesting depth (`outermost object == 1`).
pub const MAX_REQUEST_JSON_DEPTH: usize = 18;

/// Maximum shared retrieval attempts across inner `input_reports` provenance resolution.
pub const MAX_INNER_PROVENANCE_RETRIEVALS: usize = 32;

/// Normative maximum `fresh_value` lifetime (`expires_at - issued_at`, in seconds).
pub const MAX_FRESH_VALUE_SECONDS: i64 = 300;

/// Normative maximum allowed future skew for `fresh_value.issued_at` (in seconds).
pub const MAX_FUTURE_SKEW_SECONDS: i64 = 5;

/// Normative `{namespace, value}` principal descriptor (audience / issuer).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Principal {
    pub namespace: String,
    pub value: String,
}

impl Principal {
    /// Construct a new [`Principal`].
    pub fn new(namespace: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            value: value.into(),
        }
    }

    fn from_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        if obj.len() != 2 {
            return None;
        }
        let namespace = obj.get("namespace")?.as_str()?;
        let value = obj.get("value")?.as_str()?;
        if !is_nonempty_512(namespace) || !is_nonempty_512(value) {
            return None;
        }
        Some(Self {
            namespace: namespace.to_string(),
            value: value.to_string(),
        })
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "namespace".to_string(),
            Value::String(self.namespace.clone()),
        );
        m.insert("value".to_string(), Value::String(self.value.clone()));
        Value::Object(m)
    }
}

/// Issuer-supplied freshness nonce descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FreshValue {
    pub value: String,
    pub issuer: Principal,
    pub issued_at: String,
    pub expires_at: String,
}

impl FreshValue {
    fn from_value(v: &Value) -> Option<Self> {
        let obj = v.as_object()?;
        if obj.len() != 4 {
            return None;
        }
        let value = obj.get("value")?.as_str()?.to_string();
        let issuer = Principal::from_value(obj.get("issuer")?)?;
        let issued_at = obj.get("issued_at")?.as_str()?.to_string();
        let expires_at = obj.get("expires_at")?.as_str()?.to_string();
        Some(Self {
            value,
            issuer,
            issued_at,
            expires_at,
        })
    }

    fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert(
            "expires_at".to_string(),
            Value::String(self.expires_at.clone()),
        );
        m.insert(
            "issued_at".to_string(),
            Value::String(self.issued_at.clone()),
        );
        m.insert("issuer".to_string(), self.issuer.to_value());
        m.insert("value".to_string(), Value::String(self.value.clone()));
        Value::Object(m)
    }
}

/// An issuer challenge record binding a `fresh_value` to its exact target `audience`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IssuedFreshValue {
    pub fresh_value: FreshValue,
    pub audience: Principal,
}

/// Producer software descriptor (`tool` object; carries no release-signature field).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestTool {
    pub name: String,
    pub version: String,
}

/// Declared `bindings.session_key` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SessionKeyBindingMode {
    #[serde(rename = "present")]
    Present,
    #[serde(rename = "deferred")]
    Deferred,
    #[serde(rename = "not-possible")]
    NotPossible,
}

impl SessionKeyBindingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Deferred => "deferred",
            Self::NotPossible => "not-possible",
        }
    }
}

/// Session-key metadata carried when `bindings.session_key == "present"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestSessionKey {
    pub key_ref: String,
    pub representation_profile: ProfileRef,
    pub public_key_digest: String,
}

/// Detached possession-proof metadata carried when `bindings.session_key == "present"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestProof {
    pub suite: ProfileRef,
    pub transcript_digest: String,
    pub signature_digest: String,
}

/// Authoritative profile cryptographic suite selection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoProfileStatus {
    /// Default staged state in `profile.json`: `bindings.session_key == "present"` is refused.
    #[default]
    NotSelected,
    /// Concrete suite(s) enabled via `accepted_suites`, `accepted_key_representations`, and a `SignatureVerifier`.
    Selected,
}

/// Outcome returned by a caller-registered synchronous [`SignatureVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureVerifyResult {
    /// Detached signature cryptographically verified over the canonical transcript.
    Valid,
    /// Detached signature failed cryptographic verification (`request-proof-invalid`).
    Invalid,
    /// Verifier was unavailable or encountered an operational error (`proof-verifier-unavailable`).
    Unavailable,
}

/// Synchronous cryptographic verification seam supplied by callers when a proof suite is enabled.
///
/// Implementations receive owned byte slices (`public_key_bytes`, `transcript_bytes`,
/// `signature_bytes`) with no internal replay-store locks held across the call.
pub trait SignatureVerifier {
    fn verify(
        &self,
        suite: &ProfileRef,
        key_representation: &ProfileRef,
        public_key_bytes: &[u8],
        transcript_bytes: &[u8],
        signature_bytes: &[u8],
    ) -> SignatureVerifyResult;
}

/// Outcome of the atomic replay-store commit point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayClaimOutcome {
    /// Both `(issuer, fresh_value)` and `(issuer, request_id)` were atomically claimed.
    Claimed,
    /// `commit_now >= fresh_value.expires_at` at commit time (neither key mutated).
    FreshValueExpired,
    /// `(issuer, fresh_value)` was already claimed (neither key mutated).
    FreshValueReplayed,
    /// `(issuer, request_id)` was already claimed (neither key mutated).
    RequestIdReplayed,
    /// Replay store was unavailable or uncertain (fail-closed; neither key mutated).
    Unavailable,
}

/// Atomic single-use replay store seam for `(issuer, fresh_value)` and `(issuer, request_id)`.
pub trait RequestReplayStore {
    fn atomic_claim(
        &self,
        issuer: &Principal,
        fresh_value: &str,
        request_id: &str,
        expires_at_unix: i64,
        commit_now_unix: i64,
    ) -> ReplayClaimOutcome;
}

#[derive(Default)]
struct InMemoryReplayState {
    claimed_fresh_values: HashSet<(Principal, String)>,
    claimed_request_ids: HashSet<(Principal, String)>,
}

/// Thread-safe in-memory [`RequestReplayStore`] enforcing atomic dual-key claim
/// and commit-time strictly-before expiry checks.
#[derive(Default)]
pub struct InMemoryReplayStore {
    state: Mutex<InMemoryReplayState>,
}

impl InMemoryReplayStore {
    /// Create a new empty in-memory replay store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl RequestReplayStore for InMemoryReplayStore {
    fn atomic_claim(
        &self,
        issuer: &Principal,
        fresh_value: &str,
        request_id: &str,
        expires_at_unix: i64,
        commit_now_unix: i64,
    ) -> ReplayClaimOutcome {
        let Ok(mut guard) = self.state.lock() else {
            return ReplayClaimOutcome::Unavailable;
        };
        if commit_now_unix >= expires_at_unix {
            return ReplayClaimOutcome::FreshValueExpired;
        }
        let fv_key = (issuer.clone(), fresh_value.to_string());
        if guard.claimed_fresh_values.contains(&fv_key) {
            return ReplayClaimOutcome::FreshValueReplayed;
        }
        let req_key = (issuer.clone(), request_id.to_string());
        if guard.claimed_request_ids.contains(&req_key) {
            return ReplayClaimOutcome::RequestIdReplayed;
        }
        guard.claimed_fresh_values.insert(fv_key);
        guard.claimed_request_ids.insert(req_key);
        ReplayClaimOutcome::Claimed
    }
}

/// Local bounded `input_reports` entry supplied by the caller for inner report
/// provenance resolution (no automatic network retrieval).
#[derive(Debug, Clone)]
pub enum RequestInputReport {
    /// Raw UTF-8 JSON bytes admitted through the full `identity-evidence/v0` wire boundary.
    RawBytes(Vec<u8>),
    /// Pre-parsed JSON object verified against `identity-evidence/v0` wire caps and report shape.
    Value(Value),
}

/// Verifier policy and context for [`admit_identity_evidence_request`].
pub struct RequestAdmissionContext<'a> {
    pub expected_audience: Principal,
    pub expected_issuer: Principal,
    pub issued_fresh_values: Vec<IssuedFreshValue>,
    /// Current evaluation time (strict whole-second UTC RFC 3339 instant).
    pub now_utc: String,
    /// Optional commit-time instant for the atomic replay commit expiry re-check.
    /// Defaults to `now_utc` when `None`.
    pub commit_now_utc: Option<String>,
    /// Accepted `(format_profile.id, format_profile.revision) -> expected evidence method` map.
    pub profile_methods: BTreeMap<ProfileRef, String>,
    /// Local bounded input-report resolution map keyed by `report_id`.
    pub input_reports: BTreeMap<String, RequestInputReport>,
    /// Crypto profile status (`NotSelected` by default).
    pub crypto_profile_status: CryptoProfileStatus,
    /// Accepted `(id, revision)` proof suites when `crypto_profile_status == Selected`.
    pub accepted_suites: Vec<ProfileRef>,
    /// Accepted `(id, revision)` key representations when `crypto_profile_status == Selected`.
    pub accepted_key_representations: Vec<ProfileRef>,
    /// Caller-registered synchronous signature verifier (required when suite is selected and key is present).
    pub verifier: Option<&'a dyn SignatureVerifier>,
    /// Detached canonical public-key bytes supplied alongside the request when `bindings.session_key == "present"`.
    pub supplied_public_key: Option<Vec<u8>>,
    /// Detached signature bytes supplied alongside the request when `bindings.session_key == "present"`.
    pub supplied_signature: Option<Vec<u8>>,
    /// Atomic replay store (required; missing store fails closed with `request-replay-store-unavailable`).
    pub replay_store: Option<&'a dyn RequestReplayStore>,
    /// Optional tighter `fresh_value` window ceiling in seconds (clamped to `<= 300`).
    pub max_fresh_value_seconds: Option<i64>,
    /// Optional tighter future skew tolerance in seconds (clamped to `<= 5`).
    pub max_future_skew_seconds: Option<i64>,
}

/// Admitted `identity-evidence-request/v0` receipt returned on successful admission.
#[derive(Debug, Clone, PartialEq)]
pub struct AdmittedRequest {
    /// RFC 8785 canonical JSON bytes of the outer request envelope.
    pub canonical_bytes: Vec<u8>,
    /// `sha256:` digest of `canonical_bytes`.
    pub envelope_digest: String,
    /// `sha256:` digest of the unsigned request core (top-level `proof` removed).
    pub request_digest: String,
    /// `request_id` from the admitted request.
    pub request_id: String,
    /// `evidence.report_id` from the admitted request.
    pub report_id: String,
    /// `evidence.report_digest` (verified against `JCS(evidence.report)`).
    pub report_digest: String,
    /// Verified `bindings.session_key` mode.
    pub session_key_mode: SessionKeyBindingMode,
    /// Parsed duplicate-free request JSON value.
    pub value: Value,
}

/// Inputs for [`build_identity_evidence_request`].
#[derive(Debug, Clone)]
pub struct RequestBuildInput {
    pub request_id: String,
    pub created_at: String,
    pub audience: Principal,
    pub fresh_value: FreshValue,
    pub report: Value,
    pub tool: RequestTool,
    pub session_key_mode: SessionKeyBindingMode,
    pub session_key: Option<RequestSessionKey>,
    pub proof: Option<RequestProof>,
}

fn err_req(code: &'static str) -> EvidenceError {
    EvidenceError::new(code)
}

fn request_wire_limits() -> Limits {
    Limits {
        max_bytes: MAX_REQUEST_BYTES,
        max_depth: MAX_REQUEST_JSON_DEPTH,
        ..Limits::default()
    }
}

/// Upper bound on intermediate `serde_json::to_vec` bytes passed to the JCS
/// canonicalizer for in-memory request values. Keeps received-wire caps on
/// actual received bytes while bounding internal canonicalization work.
const MAX_INTERNAL_REQUEST_ENCODE_BYTES: usize = MAX_REQUEST_BYTES * 4;

fn request_internal_encode_limits() -> Limits {
    Limits {
        max_bytes: MAX_INTERNAL_REQUEST_ENCODE_BYTES,
        max_depth: MAX_REQUEST_JSON_DEPTH,
        ..Limits::default()
    }
}

fn is_safe_profile_id(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=512).contains(&b.len()) && b.iter().all(|&c| (0x21..=0x7E).contains(&c))
}

fn is_safe_profile_ref_obj(v: &Value) -> bool {
    let Some(obj) = v.as_object() else {
        return false;
    };
    if obj.len() != 2 {
        return false;
    }
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return false;
    };
    let Some(rev) = obj.get("revision").and_then(Value::as_str) else {
        return false;
    };
    is_safe_profile_id(id) && is_sha256_digest(rev)
}

fn profile_ref_from_value(v: &Value) -> Option<ProfileRef> {
    let obj = v.as_object()?;
    if obj.len() != 2 {
        return None;
    }
    let id = obj.get("id")?.as_str()?;
    let rev = obj.get("revision")?.as_str()?;
    Some(ProfileRef::new(id, rev))
}

fn is_request_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn is_tool_str(s: &str) -> bool {
    let count = s.chars().count();
    (1..=128).contains(&count)
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Validate canonical unpadded Base64url encoding decoding to at least 16 bytes (128 bits).
pub fn is_valid_fresh_value_token(value: &str) -> bool {
    let b = value.as_bytes();
    if !(22..=256).contains(&b.len()) {
        return false;
    }
    let rem = b.len() % 4;
    if rem == 1 {
        return false;
    }
    let mut vals = Vec::with_capacity(b.len());
    for &ch in b {
        let Some(v) = b64url_val(ch) else {
            return false;
        };
        vals.push(v);
    }
    let decoded_len = (b.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => unreachable!(),
        };
    if decoded_len < 16 {
        return false;
    }
    // Canonical check: unused trailing padding bits MUST be zero.
    match rem {
        0 => true,
        2 => (vals[vals.len() - 1] & 0x0F) == 0,
        3 => (vals[vals.len() - 1] & 0x03) == 0,
        _ => false,
    }
}

fn json_nesting_depth(value: &Value) -> usize {
    let mut max_depth = 0usize;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((node, cur)) = stack.pop() {
        match node {
            Value::Object(map) => {
                let nxt = cur + 1;
                if nxt > max_depth {
                    max_depth = nxt;
                }
                for v in map.values() {
                    if v.is_object() || v.is_array() {
                        stack.push((v, nxt));
                    }
                }
            }
            Value::Array(arr) => {
                let nxt = cur + 1;
                if nxt > max_depth {
                    max_depth = nxt;
                }
                for item in arr {
                    if item.is_object() || item.is_array() {
                        stack.push((item, nxt));
                    }
                }
            }
            _ => {}
        }
    }
    max_depth
}

/// Measure the exact received UTF-8 byte span of top-level `evidence.report` in
/// an already-validated JSON document (`raw`).
fn extract_received_inner_report_bytes(raw: &[u8]) -> Option<usize> {
    let n = raw.len();

    let skip_ws = |mut i: usize| -> usize {
        while i < n && matches!(raw[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        i
    };

    let scan_string = |start: usize| -> Option<(String, usize)> {
        if start >= n || raw[start] != b'"' {
            return None;
        }
        let mut end = start + 1;
        while end < n {
            let c = raw[end];
            if c == b'\\' {
                end = end.checked_add(2)?;
                continue;
            }
            if c == b'"' {
                let parsed: String = serde_json::from_slice(&raw[start..=end]).ok()?;
                return Some((parsed, end + 1));
            }
            end += 1;
        }
        None
    };

    let skip_value = |start: usize| -> Option<usize> {
        let i = skip_ws(start);
        if i >= n {
            return None;
        }
        match raw[i] {
            b'"' => scan_string(i).map(|(_, nxt)| nxt),
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut in_str = false;
                let mut esc = false;
                let mut j = i;
                while j < n {
                    let c = raw[j];
                    if in_str {
                        if esc {
                            esc = false;
                        } else if c == b'\\' {
                            esc = true;
                        } else if c == b'"' {
                            in_str = false;
                        }
                    } else {
                        match c {
                            b'"' => in_str = true,
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth = depth.checked_sub(1)?;
                                if depth == 0 {
                                    return Some(j + 1);
                                }
                            }
                            _ => {}
                        }
                    }
                    j += 1;
                }
                None
            }
            _ => {
                let mut j = i;
                while j < n && !matches!(raw[j], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
                {
                    j += 1;
                }
                Some(j)
            }
        }
    };

    let find_member_span =
        |obj_start: usize, obj_end: usize, target_key: &str| -> Option<(usize, usize)> {
            let mut i = skip_ws(obj_start + 1);
            if i < obj_end && raw[i] == b'}' {
                return None;
            }
            while i < obj_end {
                i = skip_ws(i);
                if i >= obj_end || raw[i] != b'"' {
                    return None;
                }
                let (key, next_i) = scan_string(i)?;
                i = skip_ws(next_i);
                if i >= obj_end || raw[i] != b':' {
                    return None;
                }
                let val_start = skip_ws(i + 1);
                let val_end = skip_value(val_start)?;
                if key == target_key {
                    return Some((val_start, val_end));
                }
                i = skip_ws(val_end);
                if i < obj_end && raw[i] == b',' {
                    i += 1;
                } else {
                    break;
                }
            }
            None
        };

    let root_start = skip_ws(0);
    if root_start >= n || raw[root_start] != b'{' {
        return None;
    }
    let root_end = skip_value(root_start)?;
    let (ev_start, ev_end) = find_member_span(root_start, root_end, "evidence")?;
    if ev_start >= n || raw[ev_start] != b'{' {
        return None;
    }
    let (rep_start, rep_end) = find_member_span(ev_start, ev_end, "report")?;
    Some(rep_end - rep_start)
}

fn to_canonical_request_bytes(value: &Value) -> Result<Vec<u8>, EvidenceError> {
    let raw = serde_json::to_vec(value).map_err(|_| err_req("request-wire-invalid"))?;
    if raw.len() > MAX_INTERNAL_REQUEST_ENCODE_BYTES {
        return Err(err_req("request-wire-invalid"));
    }
    let canonical = canonprims_json::canonicalize(&raw, &request_internal_encode_limits())
        .map_err(|_| err_req("request-wire-invalid"))?;
    if canonical.len() > MAX_REQUEST_BYTES {
        return Err(err_req("request-wire-invalid"));
    }
    Ok(canonical)
}

/// Enforce `identity-evidence-request/v0` wire admission limits over raw UTF-8 JSON bytes:
///
/// 1. Outer received and canonical byte caps (`<= 327,680` bytes), strict UTF-8,
///    RFC 7493 I-JSON, duplicate-key refusal, finite binary64 numbers, and outer
///    nesting depth `<= 18`;
/// 2. Top-level JSON object requirement;
/// 3. Received and canonical byte caps (`<= 262,144` bytes) and nesting depth
///    (`<= 16`) on embedded `evidence.report` when present as an object.
pub fn admit_request_bytes(raw: &[u8]) -> Result<AdmittedWire, EvidenceError> {
    if raw.len() > MAX_REQUEST_BYTES {
        return Err(err_req("request-wire-invalid"));
    }
    let canonical_bytes = canonprims_json::canonicalize(raw, &request_wire_limits())
        .map_err(|_| err_req("request-wire-invalid"))?;
    if canonical_bytes.len() > MAX_REQUEST_BYTES {
        return Err(err_req("request-wire-invalid"));
    }
    let value: Value =
        serde_json::from_slice(&canonical_bytes).map_err(|_| err_req("request-wire-invalid"))?;
    if !value.is_object() {
        return Err(err_req("request-wire-invalid"));
    }
    if json_nesting_depth(&value) > MAX_REQUEST_JSON_DEPTH {
        return Err(err_req("request-wire-invalid"));
    }
    if let Some(recv_inner) = extract_received_inner_report_bytes(raw) {
        if recv_inner > MAX_REPORT_BYTES {
            return Err(err_req("request-wire-invalid"));
        }
    }
    if let Some(report) = value
        .get("evidence")
        .and_then(Value::as_object)
        .and_then(|ev| ev.get("report"))
        .filter(|r| r.is_object())
    {
        if json_nesting_depth(report) > MAX_JSON_DEPTH {
            return Err(err_req("request-wire-invalid"));
        }
        let canon_inner =
            to_canonical_json_bytes(report).map_err(|_| err_req("request-wire-invalid"))?;
        if canon_inner.len() > MAX_CANONICAL_BYTES {
            return Err(err_req("request-wire-invalid"));
        }
    }
    let digest = DigestAlg::Sha256.format(&canonical_bytes);
    Ok(AdmittedWire {
        canonical_bytes,
        digest,
        value,
    })
}

/// Enforce `identity-evidence-request/v0` wire admission over a byte stream with
/// bounded buffering (`Read::take(MAX_REQUEST_BYTES + 1)`).
pub fn admit_request_reader(reader: impl Read) -> Result<AdmittedWire, EvidenceError> {
    let mut buf = Vec::new();
    reader
        .take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| err_req("request-wire-invalid"))?;
    if buf.len() > MAX_REQUEST_BYTES {
        return Err(err_req("request-wire-invalid"));
    }
    admit_request_bytes(&buf)
}

/// Compute the domain-separated `session_key.public_key_digest`:
///
/// ```text
/// "sha256:" + lowercase_hex(SHA-256(
///     "3leaps-public-key-digest-v0" || 0x00
///     || ascii(rep_profile_id) || 0x00
///     || canonical_pubkey_bytes
/// ))
/// ```
pub fn compute_public_key_digest(
    rep_profile_id: &str,
    canonical_pubkey_bytes: &[u8],
) -> Result<String, EvidenceError> {
    if !is_safe_profile_id(rep_profile_id) {
        return Err(err_req("request-shape-invalid"));
    }
    let mut preimage = Vec::with_capacity(
        PUBLIC_KEY_DIGEST_DOMAIN.len() + 2 + rep_profile_id.len() + canonical_pubkey_bytes.len(),
    );
    preimage.extend_from_slice(PUBLIC_KEY_DIGEST_DOMAIN.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(rep_profile_id.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(canonical_pubkey_bytes);
    Ok(DigestAlg::Sha256.format(&preimage))
}

/// Compute `request_digest = "sha256:" + hex(SHA-256(JCS(unsigned_request_core)))`,
/// where `unsigned_request_core` is the request object with top-level `"proof"` removed.
pub fn compute_request_digest(req: &Value) -> Result<String, EvidenceError> {
    let Some(obj) = req.as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    let mut core = obj.clone();
    core.remove("proof");
    let canonical = to_canonical_request_bytes(&Value::Object(core))?;
    Ok(DigestAlg::Sha256.format(&canonical))
}

/// Construct and canonicalize the dedicated `identity-evidence-request/v0`
/// possession-proof transcript object, returning its RFC 8785 canonical bytes,
/// `sha256:` digest, and parsed value.
pub fn build_possession_proof_transcript(req: &Value) -> Result<AdmittedWire, EvidenceError> {
    let Some(obj) = req.as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    let Some(audience) = obj.get("audience") else {
        return Err(err_req("request-shape-invalid"));
    };
    let Some(contract) = obj.get("contract") else {
        return Err(err_req("request-shape-invalid"));
    };
    let Some(fresh_value) = obj.get("fresh_value") else {
        return Err(err_req("request-shape-invalid"));
    };
    let Some(session_key) = obj.get("session_key") else {
        return Err(err_req("request-shape-invalid"));
    };
    let Some(proof_suite) = obj
        .get("proof")
        .and_then(Value::as_object)
        .and_then(|p| p.get("suite"))
    else {
        return Err(err_req("request-shape-invalid"));
    };
    let request_digest = compute_request_digest(req)?;

    let mut transcript = Map::new();
    transcript.insert("audience".to_string(), audience.clone());
    transcript.insert("contract".to_string(), contract.clone());
    transcript.insert(
        "domain".to_string(),
        Value::String(REQUEST_TRANSCRIPT_DOMAIN.to_string()),
    );
    transcript.insert("fresh_value".to_string(), fresh_value.clone());
    transcript.insert("proof_suite".to_string(), proof_suite.clone());
    transcript.insert("request_digest".to_string(), Value::String(request_digest));
    transcript.insert("session_key".to_string(), session_key.clone());

    let value = Value::Object(transcript);
    let canonical_bytes = to_canonical_request_bytes(&value)?;
    let digest = DigestAlg::Sha256.format(&canonical_bytes);
    Ok(AdmittedWire {
        canonical_bytes,
        digest,
        value,
    })
}

fn check_exact_keys(obj: &Map<String, Value>, required: &[&str], optional: &[&str]) -> bool {
    for &req in required {
        if !obj.contains_key(req) {
            return false;
        }
    }
    for key in obj.keys() {
        let k = key.as_str();
        if !required.contains(&k) && !optional.contains(&k) {
            return false;
        }
    }
    true
}

/// Validate an `identity-evidence-request/v0` object against the closed
/// `request.schema.json` outer schema (including the conditional `bindings.session_key`
/// <-> `session_key`/`proof` rule).
pub fn validate_request_shape(req: &Value) -> Result<(), EvidenceError> {
    let Some(obj) = req.as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    let required = [
        "contract",
        "request_id",
        "created_at",
        "audience",
        "fresh_value",
        "evidence",
        "tool",
        "bindings",
    ];
    let optional = ["session_key", "proof"];
    if !check_exact_keys(obj, &required, &optional) {
        return Err(err_req("request-shape-invalid"));
    }

    if obj.get("contract").and_then(Value::as_str) != Some(IDENTITY_EVIDENCE_REQUEST_CONTRACT) {
        return Err(err_req("request-shape-invalid"));
    }
    let Some(req_id) = obj.get("request_id").and_then(Value::as_str) else {
        return Err(err_req("request-shape-invalid"));
    };
    if !is_request_id(req_id) {
        return Err(err_req("request-shape-invalid"));
    }
    let Some(created_at) = obj.get("created_at").and_then(Value::as_str) else {
        return Err(err_req("request-shape-invalid"));
    };
    if parse_strict_utc_unix(created_at).is_none() {
        return Err(err_req("request-shape-invalid"));
    }
    if !is_principal_obj(&obj["audience"]) {
        return Err(err_req("request-shape-invalid"));
    }

    // fresh_value
    let Some(fv) = obj["fresh_value"].as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !check_exact_keys(fv, &["value", "issuer", "issued_at", "expires_at"], &[]) {
        return Err(err_req("request-shape-invalid"));
    }
    let Some(fv_val) = fv["value"].as_str() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !(22..=256).contains(&fv_val.len())
        || !fv_val
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(err_req("request-shape-invalid"));
    }
    if !is_principal_obj(&fv["issuer"]) {
        return Err(err_req("request-shape-invalid"));
    }
    if fv["issued_at"]
        .as_str()
        .and_then(parse_strict_utc_unix)
        .is_none()
        || fv["expires_at"]
            .as_str()
            .and_then(parse_strict_utc_unix)
            .is_none()
    {
        return Err(err_req("request-shape-invalid"));
    }

    // evidence
    let Some(ev) = obj["evidence"].as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !check_exact_keys(ev, &["report_id", "report_digest", "report"], &[]) {
        return Err(err_req("request-shape-invalid"));
    }
    if !ev["report_id"].as_str().is_some_and(is_local_id) {
        return Err(err_req("request-shape-invalid"));
    }
    if !ev["report_digest"].as_str().is_some_and(is_sha256_digest) {
        return Err(err_req("request-shape-invalid"));
    }
    if !ev["report"].is_object() {
        return Err(err_req("request-shape-invalid"));
    }

    // tool (closed: name + version only, no release signature)
    let Some(tool) = obj["tool"].as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !check_exact_keys(tool, &["name", "version"], &[]) {
        return Err(err_req("request-shape-invalid"));
    }
    if !tool["name"].as_str().is_some_and(is_tool_str)
        || !tool["version"].as_str().is_some_and(is_tool_str)
    {
        return Err(err_req("request-shape-invalid"));
    }

    // bindings
    let Some(bindings) = obj["bindings"].as_object() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !check_exact_keys(bindings, &["fresh_value", "session_key"], &[]) {
        return Err(err_req("request-shape-invalid"));
    }
    if bindings["fresh_value"].as_str() != Some("issuer-supplied") {
        return Err(err_req("request-shape-invalid"));
    }
    let Some(sk_mode) = bindings["session_key"].as_str() else {
        return Err(err_req("request-shape-invalid"));
    };
    if !matches!(sk_mode, "present" | "deferred" | "not-possible") {
        return Err(err_req("request-shape-invalid"));
    }

    // Conditional session_key & proof presence
    let has_sk = obj.contains_key("session_key");
    let has_proof = obj.contains_key("proof");
    if sk_mode == "present" {
        if !has_sk || !has_proof {
            return Err(err_req("request-shape-invalid"));
        }
    } else if has_sk || has_proof {
        return Err(err_req("request-shape-invalid"));
    }

    if let Some(sk_val) = obj.get("session_key") {
        let Some(sk) = sk_val.as_object() else {
            return Err(err_req("request-shape-invalid"));
        };
        if !check_exact_keys(
            sk,
            &["key_ref", "representation_profile", "public_key_digest"],
            &[],
        ) {
            return Err(err_req("request-shape-invalid"));
        }
        if !sk["key_ref"].as_str().is_some_and(is_local_id)
            || !is_safe_profile_ref_obj(&sk["representation_profile"])
            || !sk["public_key_digest"]
                .as_str()
                .is_some_and(is_sha256_digest)
        {
            return Err(err_req("request-shape-invalid"));
        }
    }

    if let Some(proof_val) = obj.get("proof") {
        let Some(proof) = proof_val.as_object() else {
            return Err(err_req("request-shape-invalid"));
        };
        if !check_exact_keys(
            proof,
            &["suite", "transcript_digest", "signature_digest"],
            &[],
        ) {
            return Err(err_req("request-shape-invalid"));
        }
        if !is_safe_profile_ref_obj(&proof["suite"])
            || !proof["transcript_digest"]
                .as_str()
                .is_some_and(is_sha256_digest)
            || !proof["signature_digest"]
                .as_str()
                .is_some_and(is_sha256_digest)
        {
            return Err(err_req("request-shape-invalid"));
        }
    }

    Ok(())
}

/// Build a canonical `identity-evidence-request/v0` envelope wrapping an
/// unmodified observation-only `identity-evidence/v0` report.
pub fn build_identity_evidence_request(
    input: &RequestBuildInput,
) -> Result<AdmittedWire, EvidenceError> {
    if !input.report.is_object() {
        return Err(err_req("request-shape-invalid"));
    }
    if input.report.get("evaluator").is_some()
        || input
            .report
            .get("assessments")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    {
        return Err(err_req("request-evidence-not-observation-only"));
    }
    validate_report_shape(&input.report).map_err(|_| err_req("request-shape-invalid"))?;
    let report_id = input.report["report_id"]
        .as_str()
        .ok_or_else(|| err_req("request-shape-invalid"))?
        .to_string();
    let report_digest =
        canonical_sha256_value(&input.report).map_err(|_| err_req("request-wire-invalid"))?;

    if !is_valid_fresh_value_token(&input.fresh_value.value) {
        return Err(err_req("request-fresh-value-missing"));
    }
    let has_decl = input.report["evidence"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|item| item.get("method").and_then(Value::as_str) == Some("declaration"))
    });
    if has_decl && input.session_key_mode != SessionKeyBindingMode::NotPossible {
        return Err(err_req("request-bindings-mismatch"));
    }

    let mut ev_obj = Map::new();
    ev_obj.insert("report_id".to_string(), Value::String(report_id));
    ev_obj.insert("report_digest".to_string(), Value::String(report_digest));
    ev_obj.insert("report".to_string(), input.report.clone());

    let mut tool_obj = Map::new();
    tool_obj.insert("name".to_string(), Value::String(input.tool.name.clone()));
    tool_obj.insert(
        "version".to_string(),
        Value::String(input.tool.version.clone()),
    );

    let mut bindings_obj = Map::new();
    bindings_obj.insert(
        "fresh_value".to_string(),
        Value::String("issuer-supplied".to_string()),
    );
    bindings_obj.insert(
        "session_key".to_string(),
        Value::String(input.session_key_mode.as_str().to_string()),
    );

    let mut req = Map::new();
    req.insert(
        "contract".to_string(),
        Value::String(IDENTITY_EVIDENCE_REQUEST_CONTRACT.to_string()),
    );
    req.insert(
        "request_id".to_string(),
        Value::String(input.request_id.clone()),
    );
    req.insert(
        "created_at".to_string(),
        Value::String(input.created_at.clone()),
    );
    req.insert("audience".to_string(), input.audience.to_value());
    req.insert("fresh_value".to_string(), input.fresh_value.to_value());
    req.insert("evidence".to_string(), Value::Object(ev_obj));
    req.insert("tool".to_string(), Value::Object(tool_obj));
    req.insert("bindings".to_string(), Value::Object(bindings_obj));

    if let Some(sk) = &input.session_key {
        let mut rep_obj = Map::new();
        rep_obj.insert(
            "id".to_string(),
            Value::String(sk.representation_profile.id.clone()),
        );
        rep_obj.insert(
            "revision".to_string(),
            Value::String(sk.representation_profile.revision.clone()),
        );
        let mut sk_obj = Map::new();
        sk_obj.insert("key_ref".to_string(), Value::String(sk.key_ref.clone()));
        sk_obj.insert("representation_profile".to_string(), Value::Object(rep_obj));
        sk_obj.insert(
            "public_key_digest".to_string(),
            Value::String(sk.public_key_digest.clone()),
        );
        req.insert("session_key".to_string(), Value::Object(sk_obj));
    }

    if let Some(proof) = &input.proof {
        let mut suite_obj = Map::new();
        suite_obj.insert("id".to_string(), Value::String(proof.suite.id.clone()));
        suite_obj.insert(
            "revision".to_string(),
            Value::String(proof.suite.revision.clone()),
        );
        let mut p_obj = Map::new();
        p_obj.insert("suite".to_string(), Value::Object(suite_obj));
        p_obj.insert(
            "transcript_digest".to_string(),
            Value::String(proof.transcript_digest.clone()),
        );
        p_obj.insert(
            "signature_digest".to_string(),
            Value::String(proof.signature_digest.clone()),
        );
        req.insert("proof".to_string(), Value::Object(p_obj));
    }

    let val = Value::Object(req);
    validate_request_shape(&val)?;
    let canonical_bytes = to_canonical_request_bytes(&val)?;
    admit_request_bytes(&canonical_bytes)
}

fn validate_inner_report_dag(
    report: &Value,
    input_reports: &BTreeMap<String, RequestInputReport>,
) -> Result<(), EvidenceError> {
    let mut retrieval_attempts: usize = 0;

    fn walk(
        rep: &Value,
        depth: usize,
        active_ids: &mut HashSet<String>,
        input_reports: &BTreeMap<String, RequestInputReport>,
        retrieval_attempts: &mut usize,
    ) -> Result<(), EvidenceError> {
        let Some(rep_obj) = rep.as_object() else {
            return Err(err_req("request-evidence-invalid"));
        };
        if depth > 0 {
            if json_nesting_depth(rep) > MAX_JSON_DEPTH {
                return Err(err_req("request-evidence-invalid"));
            }
            let canon =
                to_canonical_json_bytes(rep).map_err(|_| err_req("request-evidence-invalid"))?;
            if canon.len() > MAX_CANONICAL_BYTES {
                return Err(err_req("request-evidence-invalid"));
            }
            validate_report_shape(rep).map_err(|_| err_req("request-evidence-invalid"))?;
        }

        let Some(inputs) = rep_obj.get("input_reports").and_then(Value::as_array) else {
            return Err(err_req("request-evidence-invalid"));
        };
        let mut seen_local_ids = HashSet::new();
        let mut seen_report_ids = HashSet::new();
        for src in inputs {
            let Some(src_obj) = src.as_object() else {
                return Err(err_req("request-evidence-invalid"));
            };
            let Some(id) = src_obj.get("id").and_then(Value::as_str) else {
                return Err(err_req("request-evidence-invalid"));
            };
            let Some(rid) = src_obj.get("report_id").and_then(Value::as_str) else {
                return Err(err_req("request-evidence-invalid"));
            };
            if !seen_local_ids.insert(id.to_string()) || !seen_report_ids.insert(rid.to_string()) {
                return Err(err_req("request-evidence-invalid"));
            }
        }

        // Run identity-evidence/v0 necessary_conditions on local collections & timestamps.
        let mut local_rep = rep.clone();
        if let Some(local_obj) = local_rep.as_object_mut() {
            local_obj.insert("input_reports".to_string(), Value::Array(Vec::new()));
            for coll in ["evidence", "capabilities"] {
                if let Some(arr) = local_obj.get_mut(coll).and_then(Value::as_array_mut) {
                    for item in arr {
                        if let Some(m) = item.as_object_mut() {
                            m.remove("origin");
                        }
                    }
                }
            }
        }
        necessary_conditions(&local_rep, None).map_err(|_| err_req("request-evidence-invalid"))?;

        let mut indexes: HashMap<&'static str, HashMap<String, &Value>> = HashMap::new();
        for coll in ["subjects", "identifiers", "keys", "claims"] {
            let mut m = HashMap::new();
            if let Some(arr) = rep_obj.get(coll).and_then(Value::as_array) {
                for item in arr {
                    if let Some(id) = item.get("id").and_then(Value::as_str) {
                        m.insert(id.to_string(), item);
                    }
                }
            }
            indexes.insert(coll, m);
        }

        let created = rep_obj
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_strict_utc_unix)
            .ok_or_else(|| err_req("request-evidence-invalid"))?;
        let rep_id = rep_obj
            .get("report_id")
            .and_then(Value::as_str)
            .ok_or_else(|| err_req("request-evidence-invalid"))?;

        let mut resolved: HashMap<String, Value> = HashMap::new();
        for src in inputs {
            *retrieval_attempts += 1;
            if *retrieval_attempts > MAX_INNER_PROVENANCE_RETRIEVALS {
                return Err(err_req("request-evidence-invalid"));
            }
            let src_obj = src
                .as_object()
                .ok_or_else(|| err_req("request-evidence-invalid"))?;
            let src_local_id = src_obj
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| err_req("request-evidence-invalid"))?;
            let src_rid = src_obj
                .get("report_id")
                .and_then(Value::as_str)
                .ok_or_else(|| err_req("request-evidence-invalid"))?;
            let expected_digest = src_obj
                .get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| err_req("request-evidence-invalid"))?;

            if active_ids.contains(src_rid) || src_rid == rep_id {
                return Err(err_req("request-evidence-invalid"));
            }
            if depth + 1 > MAX_PROVENANCE_DEPTH {
                return Err(err_req("request-evidence-invalid"));
            }
            let Some(entry) = input_reports.get(src_rid) else {
                return Err(err_req("request-evidence-invalid"));
            };
            let (original, original_digest) = match entry {
                RequestInputReport::RawBytes(raw) => {
                    let admitted =
                        admit_report_bytes(raw).map_err(|_| err_req("request-evidence-invalid"))?;
                    (admitted.value, admitted.digest)
                }
                RequestInputReport::Value(val) => {
                    if !val.is_object() || json_nesting_depth(val) > MAX_JSON_DEPTH {
                        return Err(err_req("request-evidence-invalid"));
                    }
                    let dig = canonical_sha256_value(val)
                        .map_err(|_| err_req("request-evidence-invalid"))?;
                    (val.clone(), dig)
                }
            };
            if original.get("report_id").and_then(Value::as_str) != Some(src_rid) {
                return Err(err_req("request-evidence-invalid"));
            }
            if original_digest != expected_digest {
                return Err(err_req("request-evidence-invalid"));
            }
            let orig_created = original
                .get("created_at")
                .and_then(Value::as_str)
                .and_then(parse_strict_utc_unix)
                .ok_or_else(|| err_req("request-evidence-invalid"))?;
            if orig_created > created {
                return Err(err_req("request-evidence-invalid"));
            }

            active_ids.insert(src_rid.to_string());
            let walk_res = walk(
                &original,
                depth + 1,
                active_ids,
                input_reports,
                retrieval_attempts,
            );
            active_ids.remove(src_rid);
            walk_res?;
            resolved.insert(src_local_id.to_string(), original);
        }

        // Verify carried-forward origin records and referenced descriptors.
        for coll in ["evidence", "capabilities"] {
            let Some(arr) = rep_obj.get(coll).and_then(Value::as_array) else {
                return Err(err_req("request-evidence-invalid"));
            };
            for r in arr {
                let Some(r_obj) = r.as_object() else {
                    return Err(err_req("request-evidence-invalid"));
                };
                let Some(origin) = r_obj.get("origin").and_then(Value::as_object) else {
                    continue;
                };
                let Some(input_ref) = origin.get("input_ref").and_then(Value::as_str) else {
                    return Err(err_req("request-evidence-invalid"));
                };
                let Some(record_ref) = origin.get("record_ref").and_then(Value::as_str) else {
                    return Err(err_req("request-evidence-invalid"));
                };
                let Some(source) = resolved.get(input_ref) else {
                    return Err(err_req("request-evidence-invalid"));
                };
                let old = source
                    .get(coll)
                    .and_then(Value::as_array)
                    .and_then(|s_arr| {
                        s_arr
                            .iter()
                            .find(|x| x.get("id").and_then(Value::as_str) == Some(record_ref))
                    })
                    .ok_or_else(|| err_req("request-evidence-invalid"))?;

                let mut stripped = r_obj.clone();
                stripped.remove("origin");
                let mut old_stripped = old
                    .as_object()
                    .ok_or_else(|| err_req("request-evidence-invalid"))?
                    .clone();
                old_stripped.remove("origin");
                if !json_equal(&Value::Object(stripped), &Value::Object(old_stripped)) {
                    return Err(err_req("request-evidence-invalid"));
                }

                let mut refs: Vec<(&'static str, &str)> = Vec::new();
                if let Some(sr) = r_obj.get("subject_ref").and_then(Value::as_str) {
                    refs.push(("subjects", sr));
                }
                for (field, c_name) in [("identifier_ref", "identifiers"), ("key_ref", "keys")] {
                    if let Some(id) = r_obj.get(field).and_then(Value::as_str) {
                        refs.push((c_name, id));
                    }
                }
                if let Some(c_refs) = r_obj.get("claim_refs").and_then(Value::as_array) {
                    for x in c_refs {
                        if let Some(id) = x.as_str() {
                            refs.push(("claims", id));
                        }
                    }
                }
                if let Some(comp_refs) = r_obj
                    .get("boundary")
                    .and_then(Value::as_object)
                    .and_then(|b| b.get("comparison_subject_refs"))
                    .and_then(Value::as_array)
                {
                    for x in comp_refs {
                        if let Some(id) = x.as_str() {
                            refs.push(("subjects", id));
                        }
                    }
                }

                for (c_name, rid) in refs {
                    let old_item = source
                        .get(c_name)
                        .and_then(Value::as_array)
                        .and_then(|s_arr| {
                            s_arr
                                .iter()
                                .find(|x| x.get("id").and_then(Value::as_str) == Some(rid))
                        })
                        .ok_or_else(|| err_req("request-evidence-invalid"))?;
                    let cur_item = indexes
                        .get(c_name)
                        .and_then(|m| m.get(rid))
                        .copied()
                        .ok_or_else(|| err_req("request-evidence-invalid"))?;
                    if !json_equal(old_item, cur_item) {
                        return Err(err_req("request-evidence-invalid"));
                    }
                }
            }
        }
        Ok(())
    }

    let root_id = report
        .get("report_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_req("request-evidence-invalid"))?;
    let mut active_ids = HashSet::new();
    active_ids.insert(root_id.to_string());
    walk(
        report,
        0,
        &mut active_ids,
        input_reports,
        &mut retrieval_attempts,
    )
}

/// Evaluate and admit a raw UTF-8 JSON `identity-evidence-request/v0` submission
/// through the complete fail-closed admission pipeline:
///
/// 1. Wire limits & JCS validity (outer `320 KiB` / depth `18`, inner `256 KiB` / depth `16`);
/// 2. Closed `tool` shape, canonical unpadded 128-bit Base64url `fresh_value`, bindings
///    structure, and outer closed schema;
/// 3. Audience and `(issuer, audience)`-bound `fresh_value` issuance, window, skew, and
///    strictly-before expiry;
/// 4. Inner `evidence.report_id` / RFC 8785 `report_digest`, observation-only invariant,
///    inner `identity-evidence/v0` schema + semantic + bounded `input_reports` provenance DAG,
///    and exact `(id, revision)` profile-method resolution;
/// 5. Declaration binding rule (`bindings.session_key == "not-possible"` whenever any
///    `declaration` record is present);
/// 6. Session-key & possession-proof checks (staged refusal when `NotSelected`, or suite/key-rep
///    pinning, domain-separated `public_key_digest`, detached `signature_digest`, canonical
///    `transcript_digest`, and synchronous [`SignatureVerifier`] verification on owned byte copies);
/// 7. Single atomic replay-store commit (`commit_now < expires_at`, claiming both
///    `(issuer, fresh_value)` and `(issuer, request_id)` together). No replay mutation occurs on
///    any validation or verification refusal.
pub fn admit_identity_evidence_request(
    raw: &[u8],
    ctx: &RequestAdmissionContext<'_>,
) -> Result<AdmittedRequest, EvidenceError> {
    let admitted_wire = admit_request_bytes(raw)?;
    admit_admitted_wire(admitted_wire, ctx)
}

/// Evaluate and admit a pre-parsed JSON [`Value`] through the exact same
/// `identity-evidence-request/v0` admission pipeline (re-enforcing canonical byte
/// and depth caps before schema/semantic/proof/replay admission).
pub fn admit_identity_evidence_request_value(
    req: &Value,
    ctx: &RequestAdmissionContext<'_>,
) -> Result<AdmittedRequest, EvidenceError> {
    if !req.is_object() {
        return Err(err_req("request-wire-invalid"));
    }
    if json_nesting_depth(req) > MAX_REQUEST_JSON_DEPTH {
        return Err(err_req("request-wire-invalid"));
    }
    if let Some(report) = req
        .get("evidence")
        .and_then(Value::as_object)
        .and_then(|ev| ev.get("report"))
        .filter(|r| r.is_object())
    {
        if json_nesting_depth(report) > MAX_JSON_DEPTH {
            return Err(err_req("request-wire-invalid"));
        }
        let canon_inner =
            to_canonical_json_bytes(report).map_err(|_| err_req("request-wire-invalid"))?;
        if canon_inner.len() > MAX_CANONICAL_BYTES {
            return Err(err_req("request-wire-invalid"));
        }
    }
    let canonical_bytes = to_canonical_request_bytes(req)?;
    let digest = DigestAlg::Sha256.format(&canonical_bytes);
    let value: Value =
        serde_json::from_slice(&canonical_bytes).map_err(|_| err_req("request-wire-invalid"))?;
    admit_admitted_wire(
        AdmittedWire {
            canonical_bytes,
            digest,
            value,
        },
        ctx,
    )
}

fn admit_admitted_wire(
    wire: AdmittedWire,
    ctx: &RequestAdmissionContext<'_>,
) -> Result<AdmittedRequest, EvidenceError> {
    let req = &wire.value;
    let Some(obj) = req.as_object() else {
        return Err(err_req("request-wire-invalid"));
    };

    // 2. Closed tool shape (no release-signature field)
    let Some(tool) = obj.get("tool").and_then(Value::as_object) else {
        return Err(err_req("request-shape-invalid"));
    };
    if !check_exact_keys(tool, &["name", "version"], &[]) {
        return Err(err_req("request-shape-invalid"));
    }

    // 3. Fresh value presence & canonical unpadded Base64url (>= 128 bits)
    let Some(fv_val) = obj.get("fresh_value").and_then(Value::as_object) else {
        return Err(err_req("request-fresh-value-missing"));
    };
    let Some(fv_token) = fv_val.get("value").and_then(Value::as_str) else {
        return Err(err_req("request-fresh-value-missing"));
    };
    if !is_valid_fresh_value_token(fv_token) {
        return Err(err_req("request-fresh-value-missing"));
    }

    // 4. Bindings structural check (preserves request-bindings-mismatch precedence)
    let Some(bindings) = obj.get("bindings").and_then(Value::as_object) else {
        return Err(err_req("request-shape-invalid"));
    };
    if bindings.get("fresh_value").and_then(Value::as_str) != Some("issuer-supplied") {
        return Err(err_req("request-bindings-mismatch"));
    }
    let sk_mode_str = bindings.get("session_key").and_then(Value::as_str);
    let has_key = obj.contains_key("session_key");
    let has_proof = obj.contains_key("proof");
    let session_key_mode = match sk_mode_str {
        Some("present") => {
            if !has_key || !has_proof {
                return Err(err_req("request-bindings-mismatch"));
            }
            SessionKeyBindingMode::Present
        }
        Some("deferred") => {
            if has_key || has_proof {
                return Err(err_req("request-bindings-mismatch"));
            }
            SessionKeyBindingMode::Deferred
        }
        Some("not-possible") => {
            if has_key || has_proof {
                return Err(err_req("request-bindings-mismatch"));
            }
            SessionKeyBindingMode::NotPossible
        }
        _ => return Err(err_req("request-shape-invalid")),
    };

    // 5. Outer closed schema gate
    validate_request_shape(req)?;

    // 6. Audience match
    let audience =
        Principal::from_value(&obj["audience"]).ok_or_else(|| err_req("request-shape-invalid"))?;
    if audience != ctx.expected_audience {
        return Err(err_req("request-audience-mismatch"));
    }

    // 7. Issuer and (issuer, audience)-bound fresh_value issuance
    let fresh_value = FreshValue::from_value(&obj["fresh_value"])
        .ok_or_else(|| err_req("request-shape-invalid"))?;
    if fresh_value.issuer != ctx.expected_issuer {
        return Err(err_req("request-fresh-value-unknown"));
    }
    let expected_issued = IssuedFreshValue {
        fresh_value: fresh_value.clone(),
        audience: audience.clone(),
    };
    if !ctx.issued_fresh_values.contains(&expected_issued) {
        return Err(err_req("request-fresh-value-unknown"));
    }

    // 8. Fresh value time window, future skew, and strictly-before expiry
    let now_unix =
        parse_strict_utc_unix(&ctx.now_utc).ok_or_else(|| err_req("request-shape-invalid"))?;
    let issued_unix = parse_strict_utc_unix(&fresh_value.issued_at)
        .ok_or_else(|| err_req("request-shape-invalid"))?;
    let expires_unix = parse_strict_utc_unix(&fresh_value.expires_at)
        .ok_or_else(|| err_req("request-shape-invalid"))?;

    let max_fv_secs = ctx
        .max_fresh_value_seconds
        .map_or(MAX_FRESH_VALUE_SECONDS, |v| v.min(MAX_FRESH_VALUE_SECONDS));
    let max_skew_secs = ctx
        .max_future_skew_seconds
        .map_or(MAX_FUTURE_SKEW_SECONDS, |v| {
            v.clamp(0, MAX_FUTURE_SKEW_SECONDS)
        });

    let delta = expires_unix.saturating_sub(issued_unix);
    if delta <= 0 || delta > max_fv_secs {
        return Err(err_req("request-fresh-value-expired"));
    }
    if issued_unix.saturating_sub(now_unix) > max_skew_secs {
        return Err(err_req("request-fresh-value-not-yet-valid"));
    }
    if now_unix >= expires_unix {
        return Err(err_req("request-fresh-value-expired"));
    }

    // 9. Evidence binding, digest, observation-only, inner schema, inner DAG, and profile-method pins
    let ev = obj["evidence"]
        .as_object()
        .ok_or_else(|| err_req("request-shape-invalid"))?;
    let report = &ev["report"];
    let report_id = ev["report_id"]
        .as_str()
        .ok_or_else(|| err_req("request-shape-invalid"))?;
    let report_digest = ev["report_digest"]
        .as_str()
        .ok_or_else(|| err_req("request-shape-invalid"))?;

    if report.get("report_id").and_then(Value::as_str) != Some(report_id) {
        return Err(err_req("request-evidence-digest-mismatch"));
    }
    let computed_report_digest =
        canonical_sha256_value(report).map_err(|_| err_req("request-wire-invalid"))?;
    if report_digest != computed_report_digest {
        return Err(err_req("request-evidence-digest-mismatch"));
    }

    if report.get("evaluator").is_some() {
        return Err(err_req("request-evidence-not-observation-only"));
    }
    if report
        .get("assessments")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return Err(err_req("request-evidence-not-observation-only"));
    }

    validate_report_shape(report).map_err(|_| err_req("request-shape-invalid"))?;
    validate_inner_report_dag(report, &ctx.input_reports)?;

    let mut methods_seen: BTreeSet<&str> = BTreeSet::new();
    let evidence_arr = report
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or_else(|| err_req("request-shape-invalid"))?;
    for item in evidence_arr {
        let method = item
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| err_req("request-evidence-method-mismatch"))?;
        methods_seen.insert(method);
        let fp = item
            .get("format_profile")
            .and_then(profile_ref_from_value)
            .ok_or_else(|| err_req("request-evidence-method-mismatch"))?;
        let Some(expected_method) = ctx.profile_methods.get(&fp) else {
            return Err(err_req("request-evidence-method-mismatch"));
        };
        if expected_method != method {
            return Err(err_req("request-evidence-method-mismatch"));
        }
    }

    // 10. Declaration binding constraint (applies to declaration-only and mixed-method reports)
    if methods_seen.contains("declaration")
        && session_key_mode != SessionKeyBindingMode::NotPossible
    {
        return Err(err_req("request-bindings-mismatch"));
    }

    // 11. Session key & possession proof verification
    let request_digest = compute_request_digest(req)?;
    if session_key_mode == SessionKeyBindingMode::Present {
        if ctx.crypto_profile_status == CryptoProfileStatus::NotSelected {
            return Err(err_req("request-session-key-unsupported"));
        }
        let suite = profile_ref_from_value(&obj["proof"]["suite"])
            .ok_or_else(|| err_req("request-shape-invalid"))?;
        let key_rep = profile_ref_from_value(&obj["session_key"]["representation_profile"])
            .ok_or_else(|| err_req("request-shape-invalid"))?;
        if !ctx.accepted_suites.contains(&suite) {
            return Err(err_req("unsupported-crypto-suite"));
        }
        if !ctx.accepted_key_representations.contains(&key_rep) {
            return Err(err_req("unsupported-key-representation"));
        }
        let Some(verifier) = ctx.verifier else {
            return Err(err_req("proof-verifier-unavailable"));
        };

        let Some(pubkey_bytes) = ctx.supplied_public_key.as_deref() else {
            return Err(err_req("request-key-digest-mismatch"));
        };
        if pubkey_bytes.is_empty() {
            return Err(err_req("request-key-digest-mismatch"));
        }
        let expected_pk_digest = compute_public_key_digest(&key_rep.id, pubkey_bytes)?;
        if obj["session_key"]["public_key_digest"].as_str() != Some(expected_pk_digest.as_str()) {
            return Err(err_req("request-key-digest-mismatch"));
        }

        let Some(sig_bytes) = ctx.supplied_signature.as_deref() else {
            return Err(err_req("request-proof-malformed"));
        };
        if sig_bytes.is_empty() {
            return Err(err_req("request-proof-malformed"));
        }
        let computed_sig_digest = DigestAlg::Sha256.format(sig_bytes);
        if obj["proof"]["signature_digest"].as_str() != Some(computed_sig_digest.as_str()) {
            return Err(err_req("request-proof-malformed"));
        }

        let transcript = build_possession_proof_transcript(req)?;
        if obj["proof"]["transcript_digest"].as_str() != Some(transcript.digest.as_str()) {
            return Err(err_req("request-proof-malformed"));
        }

        // Owned byte copies; no locks held across caller callback.
        let pubkey_copy = pubkey_bytes.to_vec();
        let transcript_copy = transcript.canonical_bytes;
        let sig_copy = sig_bytes.to_vec();
        match verifier.verify(&suite, &key_rep, &pubkey_copy, &transcript_copy, &sig_copy) {
            SignatureVerifyResult::Valid => {}
            SignatureVerifyResult::Invalid => return Err(err_req("request-proof-invalid")),
            SignatureVerifyResult::Unavailable => {
                return Err(err_req("proof-verifier-unavailable"))
            }
        }
    }

    // 12. Atomic replay commit point (fail-closed; ONLY after all side-effect-free checks pass)
    let Some(replay_store) = ctx.replay_store else {
        return Err(err_req("request-replay-store-unavailable"));
    };
    let commit_now_unix = match &ctx.commit_now_utc {
        Some(ts) => parse_strict_utc_unix(ts).ok_or_else(|| err_req("request-shape-invalid"))?,
        None => now_unix,
    };
    let request_id = obj["request_id"]
        .as_str()
        .ok_or_else(|| err_req("request-shape-invalid"))?
        .to_string();

    match replay_store.atomic_claim(
        &fresh_value.issuer,
        &fresh_value.value,
        &request_id,
        expires_unix,
        commit_now_unix,
    ) {
        ReplayClaimOutcome::Claimed => Ok(AdmittedRequest {
            canonical_bytes: wire.canonical_bytes,
            envelope_digest: wire.digest,
            request_digest,
            request_id,
            report_id: report_id.to_string(),
            report_digest: report_digest.to_string(),
            session_key_mode,
            value: wire.value,
        }),
        ReplayClaimOutcome::FreshValueExpired => Err(err_req("request-fresh-value-expired")),
        ReplayClaimOutcome::FreshValueReplayed => Err(err_req("request-fresh-value-replayed")),
        ReplayClaimOutcome::RequestIdReplayed => Err(err_req("request-id-replayed")),
        ReplayClaimOutcome::Unavailable => Err(err_req("request-replay-store-unavailable")),
    }
}
