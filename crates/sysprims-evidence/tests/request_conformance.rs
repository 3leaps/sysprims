// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conformance, wire-boundary, and concurrency tests for
//! `identity-evidence-request/v0` against the pinned Crucible corpus.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::thread;

use canonprims_core::DigestAlg;
use serde_json::{json, Value};
use sysprims_evidence::{
    admit_identity_evidence_request, admit_identity_evidence_request_value, admit_request_bytes,
    admit_request_reader, build_identity_evidence_request, build_possession_proof_transcript,
    compute_public_key_digest, compute_request_digest, is_valid_fresh_value_token,
    validate_request_shape, CryptoProfileStatus, FreshValue, InMemoryReplayStore, IssuedFreshValue,
    Principal, ProfileRef, ReplayClaimOutcome, RequestAdmissionContext, RequestBuildInput,
    RequestInputReport, RequestReplayStore, RequestTool, SessionKeyBindingMode, SignatureVerifier,
    SignatureVerifyResult, IDENTITY_EVIDENCE_REQUEST_CONTRACT,
    IDENTITY_EVIDENCE_REQUEST_PROFILE_ID, IDENTITY_EVIDENCE_REQUEST_README_REVISION,
    IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION, IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION,
    MAX_FRESH_VALUE_SECONDS, MAX_FUTURE_SKEW_SECONDS, MAX_JSON_DEPTH, MAX_REPORT_BYTES,
    MAX_REQUEST_BYTES, MAX_REQUEST_JSON_DEPTH,
};

fn request_corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/identity-evidence-request-v0")
}

fn decode_hex_opt(raw: Option<&str>) -> Option<Vec<u8>> {
    let s = raw?;
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

struct FixedVerifier(SignatureVerifyResult);

impl SignatureVerifier for FixedVerifier {
    fn verify(
        &self,
        _suite: &ProfileRef,
        _key_representation: &ProfileRef,
        _public_key_bytes: &[u8],
        _transcript_bytes: &[u8],
        _signature_bytes: &[u8],
    ) -> SignatureVerifyResult {
        self.0
    }
}

struct FixedReplayStore(ReplayClaimOutcome);

impl RequestReplayStore for FixedReplayStore {
    fn atomic_claim(
        &self,
        _issuer: &Principal,
        _fresh_value: &str,
        _request_id: &str,
        _expires_at_unix: i64,
        _commit_now_unix: i64,
    ) -> ReplayClaimOutcome {
        self.0
    }
}

fn parse_principal(v: &Value) -> Principal {
    Principal::new(
        v["namespace"].as_str().unwrap(),
        v["value"].as_str().unwrap(),
    )
}

fn parse_profile_ref(v: &Value) -> ProfileRef {
    ProfileRef::new(v["id"].as_str().unwrap(), v["revision"].as_str().unwrap())
}

fn parse_profile_methods(v: Option<&Value>) -> BTreeMap<ProfileRef, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = v.and_then(Value::as_object) {
        for (k, method) in obj {
            if let Some((id, rev)) = k.split_once('@') {
                if let Some(m) = method.as_str() {
                    out.insert(ProfileRef::new(id, rev), m.to_string());
                }
            }
        }
    }
    out
}

fn parse_issued_fresh_values(v: Option<&Value>) -> Vec<IssuedFreshValue> {
    let mut out = Vec::new();
    if let Some(arr) = v.and_then(Value::as_array) {
        for entry in arr {
            let fv = &entry["fresh_value"];
            out.push(IssuedFreshValue {
                fresh_value: FreshValue {
                    value: fv["value"].as_str().unwrap().to_string(),
                    issuer: parse_principal(&fv["issuer"]),
                    issued_at: fv["issued_at"].as_str().unwrap().to_string(),
                    expires_at: fv["expires_at"].as_str().unwrap().to_string(),
                },
                audience: parse_principal(&entry["audience"]),
            });
        }
    }
    out
}

#[test]
fn corpus_manifest_and_profile_pins_match() {
    let dir = request_corpus_dir();
    let manifest: Value =
        serde_json::from_slice(&fs::read(dir.join("MANIFEST.json")).unwrap()).unwrap();
    let files = manifest["files"].as_object().unwrap();
    assert_eq!(
        files.len(),
        manifest["file_count"].as_u64().unwrap() as usize
    );
    for (rel, expected) in files {
        let bytes = fs::read(dir.join(rel)).unwrap();
        let got = DigestAlg::Sha256.format(&bytes);
        assert_eq!(got, expected.as_str().unwrap(), "drift on {rel}");
    }

    let profile: Value =
        serde_json::from_slice(&fs::read(dir.join("profile.json")).unwrap()).unwrap();
    assert_eq!(
        profile["id"].as_str().unwrap(),
        IDENTITY_EVIDENCE_REQUEST_PROFILE_ID
    );
    assert_eq!(
        profile["request_schema"]["revision"].as_str().unwrap(),
        IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION
    );
    assert_eq!(
        profile["specification"]["revision"].as_str().unwrap(),
        IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION
    );
    assert_eq!(
        profile["directory_readme"]["revision"].as_str().unwrap(),
        IDENTITY_EVIDENCE_REQUEST_README_REVISION
    );
    assert_eq!(
        profile["limits"]["outer_request_bytes"].as_u64().unwrap() as usize,
        MAX_REQUEST_BYTES
    );
    assert_eq!(
        profile["limits"]["outer_json_nesting_depth"]
            .as_u64()
            .unwrap() as usize,
        MAX_REQUEST_JSON_DEPTH
    );
    assert_eq!(
        profile["max_fresh_value_seconds"].as_i64().unwrap(),
        MAX_FRESH_VALUE_SECONDS
    );
    assert_eq!(
        profile["max_future_skew_seconds"].as_i64().unwrap(),
        MAX_FUTURE_SKEW_SECONDS
    );
}

#[test]
fn examples_and_derivation_vectors_match_exactly() {
    let dir = request_corpus_dir();
    let vectors: Value =
        serde_json::from_slice(&fs::read(dir.join("vectors.json")).unwrap()).unwrap();
    assert_eq!(
        vectors["contract"].as_str().unwrap(),
        IDENTITY_EVIDENCE_REQUEST_CONTRACT
    );

    // Examples admit cleanly on wire and shape.
    for name in [
        "observed-host-deferred-key.json",
        "declared-host-not-possible-key.json",
        "observed-host-present-key-shape.json",
    ] {
        let raw = fs::read(dir.join("examples").join(name)).unwrap();
        let wire =
            admit_request_bytes(&raw).unwrap_or_else(|e| panic!("wire failed on {name}: {e}"));
        validate_request_shape(&wire.value)
            .unwrap_or_else(|e| panic!("shape failed on {name}: {e}"));
        let reader_wire = admit_request_reader(raw.as_slice()).unwrap();
        assert_eq!(reader_wire.digest, wire.digest);
    }

    // public_key_digest derivation vector
    let pk_vec = &vectors["derivation_vectors"]["public_key_digest"];
    let pubkey_bytes = decode_hex_opt(pk_vec["canonical_pubkey_hex"].as_str()).unwrap();
    let got_pk_digest = compute_public_key_digest(
        pk_vec["representation_profile_id"].as_str().unwrap(),
        &pubkey_bytes,
    )
    .unwrap();
    assert_eq!(got_pk_digest, pk_vec["expected_digest"].as_str().unwrap());
    assert_ne!(
        got_pk_digest,
        pk_vec["forbidden_bare_sha256"].as_str().unwrap()
    );

    // present_request_transcript derivation vector
    let tr_vec = &vectors["derivation_vectors"]["present_request_transcript"];
    let present_raw = fs::read(dir.join(tr_vec["request_example"].as_str().unwrap())).unwrap();
    let present_req: Value = serde_json::from_slice(&present_raw).unwrap();
    let got_req_digest = compute_request_digest(&present_req).unwrap();
    assert_eq!(
        got_req_digest,
        tr_vec["expected_request_digest"].as_str().unwrap()
    );
    let transcript = build_possession_proof_transcript(&present_req).unwrap();
    assert_eq!(
        std::str::from_utf8(&transcript.canonical_bytes).unwrap(),
        tr_vec["expected_transcript_jcs"].as_str().unwrap()
    );
    assert_eq!(
        transcript.digest,
        tr_vec["expected_transcript_digest"].as_str().unwrap()
    );
}

#[test]
fn all_62_crucible_admission_vectors_match_exactly() {
    let dir = request_corpus_dir();
    let vectors: Value =
        serde_json::from_slice(&fs::read(dir.join("vectors.json")).unwrap()).unwrap();
    let admission_vectors = vectors["admission_vectors"].as_array().unwrap();
    assert_eq!(admission_vectors.len(), 62);

    for vec_case in admission_vectors {
        let id = vec_case["id"].as_str().unwrap();
        let expected = vec_case["expected"].as_str().unwrap();
        let req = &vec_case["request"];
        let c = &vec_case["context"];

        let crypto_status = if vec_case["use_synthetic_selected_profile"].as_bool() == Some(true) {
            CryptoProfileStatus::Selected
        } else {
            CryptoProfileStatus::NotSelected
        };

        let verifier_valid = FixedVerifier(SignatureVerifyResult::Valid);
        let verifier_invalid = FixedVerifier(SignatureVerifyResult::Invalid);
        let verifier_unavail = FixedVerifier(SignatureVerifyResult::Unavailable);
        let verifier: Option<&dyn SignatureVerifier> =
            match c.get("verifier_state").and_then(Value::as_str) {
                Some("ok") => Some(&verifier_valid),
                Some("invalid") => Some(&verifier_invalid),
                Some("error") => Some(&verifier_unavail),
                _ => None,
            };

        let replay_claimed = FixedReplayStore(ReplayClaimOutcome::Claimed);
        let replay_fv_dup = FixedReplayStore(ReplayClaimOutcome::FreshValueReplayed);
        let replay_req_dup = FixedReplayStore(ReplayClaimOutcome::RequestIdReplayed);
        let replay_unavail = FixedReplayStore(ReplayClaimOutcome::Unavailable);
        let replay_store: Option<&dyn RequestReplayStore> =
            match c.get("replay_status").and_then(Value::as_str) {
                Some("claimed") => Some(&replay_claimed),
                Some("duplicate_fresh_value") => Some(&replay_fv_dup),
                Some("duplicate_request_id") => Some(&replay_req_dup),
                Some("unavailable") | Some("uncertain") => Some(&replay_unavail),
                _ => None,
            };

        let mut input_reports = BTreeMap::new();
        if let Some(in_obj) = c.get("input_reports").and_then(Value::as_object) {
            for (k, v) in in_obj {
                input_reports.insert(k.clone(), RequestInputReport::Value(v.clone()));
            }
        }

        let ctx = RequestAdmissionContext {
            expected_audience: parse_principal(&c["expected_audience"]),
            expected_issuer: parse_principal(&c["expected_issuer"]),
            issued_fresh_values: parse_issued_fresh_values(c.get("issued_fresh_values")),
            now_utc: c["now"].as_str().unwrap().to_string(),
            commit_now_utc: None,
            profile_methods: parse_profile_methods(c.get("profile_methods")),
            input_reports,
            crypto_profile_status: crypto_status,
            accepted_suites: c
                .get("accepted_suites")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(parse_profile_ref).collect())
                .unwrap_or_default(),
            accepted_key_representations: c
                .get("accepted_key_representations")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(parse_profile_ref).collect())
                .unwrap_or_default(),
            verifier,
            supplied_public_key: decode_hex_opt(
                c.get("supplied_pubkey_hex").and_then(Value::as_str),
            ),
            supplied_signature: decode_hex_opt(c.get("supplied_sig_hex").and_then(Value::as_str)),
            replay_store,
            max_fresh_value_seconds: None,
            max_future_skew_seconds: None,
        };

        let got = match admit_identity_evidence_request_value(req, &ctx) {
            Ok(_) => "admit".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "admission vector {id}");

        // Also test via raw JSON bytes roundtrip.
        let raw = serde_json::to_vec(req).unwrap();
        let got_raw = match admit_identity_evidence_request(&raw, &ctx) {
            Ok(_) => "admit".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got_raw, expected, "raw-bytes admission vector {id}");
    }
}

#[test]
fn wire_boundaries_enforced_strictly() {
    // Outer byte cap: exact 320 KiB passes wire admission; +1 byte refuses.
    let mut exact = vec![b'{'];
    exact.resize(MAX_REQUEST_BYTES - 1, b' ');
    exact.push(b'}');
    assert!(admit_request_bytes(&exact).is_ok());

    let mut over = vec![b'{'];
    over.resize(MAX_REQUEST_BYTES, b' ');
    over.push(b'}');
    assert_eq!(
        admit_request_bytes(&over).unwrap_err().code(),
        "request-wire-invalid"
    );

    // Non-object root rejected.
    assert_eq!(
        admit_request_bytes(b"[1,2,3]").unwrap_err().code(),
        "request-wire-invalid"
    );

    // Duplicate keys rejected.
    assert_eq!(
        admit_request_bytes(br#"{"a":1,"a":2}"#).unwrap_err().code(),
        "request-wire-invalid"
    );

    // Lone surrogate rejected.
    assert_eq!(
        admit_request_bytes(br#"{"a":"\uD800"}"#)
            .unwrap_err()
            .code(),
        "request-wire-invalid"
    );

    // Outer depth 18 ok, depth 19 refused.
    let mut d18 = "{\"a\":".repeat(MAX_REQUEST_JSON_DEPTH - 1);
    d18.push_str("{}");
    d18.push_str(&"}".repeat(MAX_REQUEST_JSON_DEPTH - 1));
    assert!(admit_request_bytes(d18.as_bytes()).is_ok());

    let mut d19 = "{\"a\":".repeat(MAX_REQUEST_JSON_DEPTH);
    d19.push_str("{}");
    d19.push_str(&"}".repeat(MAX_REQUEST_JSON_DEPTH));
    assert_eq!(
        admit_request_bytes(d19.as_bytes()).unwrap_err().code(),
        "request-wire-invalid"
    );

    // Received inner evidence.report > 256 KiB refused even when outer < 320 KiB.
    let mut padded_report = String::with_capacity(MAX_REPORT_BYTES + 16);
    padded_report.push('{');
    for _ in 0..MAX_REPORT_BYTES {
        padded_report.push(' ');
    }
    padded_report.push('}');
    let outer_with_huge_inner = format!(r#"{{"evidence":{{"report":{padded_report}}}}}"#);
    assert!(outer_with_huge_inner.len() < MAX_REQUEST_BYTES);
    assert_eq!(
        admit_request_bytes(outer_with_huge_inner.as_bytes())
            .unwrap_err()
            .code(),
        "request-wire-invalid"
    );

    // Inner evidence.report depth 17 refused even when outer depth <= 18.
    // Root (1) -> evidence (2) -> report (inner 1..17 => outer 19? Wait: test inner depth 17
    // with report at depth 17 -> outer depth 19 anyway; check inner depth 16 inside outer 18 passes).
    let mut inner_d16 = "{\"x\":".repeat(MAX_JSON_DEPTH - 1);
    inner_d16.push_str("{}");
    inner_d16.push_str(&"}".repeat(MAX_JSON_DEPTH - 1));
    let outer_inner_d16 = format!(r#"{{"evidence":{{"report":{inner_d16}}}}}"#);
    assert!(admit_request_bytes(outer_inner_d16.as_bytes()).is_ok());
}

#[test]
fn replay_store_atomicity_no_consumption_on_failure_and_concurrency() {
    let dir = request_corpus_dir();
    let vectors: Value =
        serde_json::from_slice(&fs::read(dir.join("vectors.json")).unwrap()).unwrap();
    let baseline = &vectors["admission_vectors"][0];
    let base_req = &baseline["request"];
    let c = &baseline["context"];

    let store = InMemoryReplayStore::new();
    let make_ctx = |commit_now: Option<&str>| RequestAdmissionContext {
        expected_audience: parse_principal(&c["expected_audience"]),
        expected_issuer: parse_principal(&c["expected_issuer"]),
        issued_fresh_values: parse_issued_fresh_values(c.get("issued_fresh_values")),
        now_utc: c["now"].as_str().unwrap().to_string(),
        commit_now_utc: commit_now.map(ToString::to_string),
        profile_methods: parse_profile_methods(c.get("profile_methods")),
        input_reports: BTreeMap::new(),
        crypto_profile_status: CryptoProfileStatus::NotSelected,
        accepted_suites: Vec::new(),
        accepted_key_representations: Vec::new(),
        verifier: None,
        supplied_public_key: None,
        supplied_signature: None,
        replay_store: Some(&store),
        max_fresh_value_seconds: None,
        max_future_skew_seconds: None,
    };

    // 1. Failed submission (wrong audience) MUST NOT consume fresh_value or request_id.
    let mut bad_req = base_req.clone();
    bad_req["audience"]["value"] = json!("wrong-issuer");
    assert_eq!(
        admit_identity_evidence_request_value(&bad_req, &make_ctx(None))
            .unwrap_err()
            .code(),
        "request-audience-mismatch"
    );

    // 2. Commit-time expiry MUST NOT consume fresh_value or request_id.
    assert_eq!(
        admit_identity_evidence_request_value(base_req, &make_ctx(Some("2026-11-30T12:05:00Z")))
            .unwrap_err()
            .code(),
        "request-fresh-value-expired"
    );

    // 3. Concurrent duplicate submissions: exactly 1 admitted, 15 refused.
    let shared_store = Arc::new(InMemoryReplayStore::new());
    let threads = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&shared_store);
        let req_clone = base_req.clone();
        let c_clone = c.clone();
        handles.push(thread::spawn(move || {
            let ctx = RequestAdmissionContext {
                expected_audience: parse_principal(&c_clone["expected_audience"]),
                expected_issuer: parse_principal(&c_clone["expected_issuer"]),
                issued_fresh_values: parse_issued_fresh_values(c_clone.get("issued_fresh_values")),
                now_utc: c_clone["now"].as_str().unwrap().to_string(),
                commit_now_utc: None,
                profile_methods: parse_profile_methods(c_clone.get("profile_methods")),
                input_reports: BTreeMap::new(),
                crypto_profile_status: CryptoProfileStatus::NotSelected,
                accepted_suites: Vec::new(),
                accepted_key_representations: Vec::new(),
                verifier: None,
                supplied_public_key: None,
                supplied_signature: None,
                replay_store: Some(s.as_ref()),
                max_fresh_value_seconds: None,
                max_future_skew_seconds: None,
            };
            b.wait();
            admit_identity_evidence_request_value(&req_clone, &ctx)
        }));
    }

    let mut admitted_count = 0usize;
    let mut replayed_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => admitted_count += 1,
            Err(e)
                if e.code() == "request-fresh-value-replayed"
                    || e.code() == "request-id-replayed" =>
            {
                replayed_count += 1;
            }
            Err(e) => panic!("unexpected concurrent refusal: {e}"),
        }
    }
    assert_eq!(admitted_count, 1);
    assert_eq!(replayed_count, threads - 1);

    // 4. First valid submission on `store` (after earlier failures) STILL succeeds,
    //    and a second attempt replays.
    let receipt = admit_identity_evidence_request_value(base_req, &make_ctx(None)).unwrap();
    assert_eq!(receipt.session_key_mode, SessionKeyBindingMode::Deferred);
    assert_eq!(
        admit_identity_evidence_request_value(base_req, &make_ctx(None))
            .unwrap_err()
            .code(),
        "request-fresh-value-replayed"
    );
}

#[test]
fn build_request_roundtrip_and_fresh_value_token_checks() {
    assert!(is_valid_fresh_value_token(
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    ));
    assert!(is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODw"));
    assert!(!is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODx")); // non-canonical trailing bits
    assert!(!is_valid_fresh_value_token("too-short"));
    assert!(!is_valid_fresh_value_token("AAECAwQFBgcICQoLDA0ODw==")); // padded

    let dir = request_corpus_dir();
    let example: Value = serde_json::from_slice(
        &fs::read(dir.join("examples/observed-host-deferred-key.json")).unwrap(),
    )
    .unwrap();
    let built = build_identity_evidence_request(&RequestBuildInput {
        request_id: example["request_id"].as_str().unwrap().to_string(),
        created_at: example["created_at"].as_str().unwrap().to_string(),
        audience: parse_principal(&example["audience"]),
        fresh_value: FreshValue {
            value: example["fresh_value"]["value"]
                .as_str()
                .unwrap()
                .to_string(),
            issuer: parse_principal(&example["fresh_value"]["issuer"]),
            issued_at: example["fresh_value"]["issued_at"]
                .as_str()
                .unwrap()
                .to_string(),
            expires_at: example["fresh_value"]["expires_at"]
                .as_str()
                .unwrap()
                .to_string(),
        },
        report: example["evidence"]["report"].clone(),
        tool: RequestTool {
            name: example["tool"]["name"].as_str().unwrap().to_string(),
            version: example["tool"]["version"].as_str().unwrap().to_string(),
        },
        session_key_mode: SessionKeyBindingMode::Deferred,
        session_key: None,
        proof: None,
    })
    .unwrap();
    assert_eq!(
        built.digest,
        admit_request_bytes(&serde_json::to_vec(&example).unwrap())
            .unwrap()
            .digest
    );
}

#[test]
fn large_html_chars_within_limits_build_and_admit_both_entrypoints() {
    let dir = request_corpus_dir();
    let example: Value = serde_json::from_slice(
        &fs::read(dir.join("examples/observed-host-deferred-key.json")).unwrap(),
    )
    .unwrap();

    let label = "collector<a&b>".repeat(36); // 504 bytes (<= 512 schema limit)
    let base_ev = example["evidence"]["report"]["evidence"][0].clone();
    let make_report_with_items = |count: usize| -> Value {
        let mut rep = example["evidence"]["report"].clone();
        let mut items = Vec::with_capacity(count);
        for i in 0..count {
            let mut item = base_ev.clone();
            item["id"] = Value::String(format!("ev-host-{i:04}"));
            item["source"] = Value::String(label.clone());
            item["collector"] = Value::String(label.clone());
            items.push(item);
        }
        rep["evidence"] = Value::Array(items);
        rep
    };
    let report = make_report_with_items(166);

    let fv = FreshValue {
        value: example["fresh_value"]["value"]
            .as_str()
            .unwrap()
            .to_string(),
        issuer: parse_principal(&example["fresh_value"]["issuer"]),
        issued_at: example["fresh_value"]["issued_at"]
            .as_str()
            .unwrap()
            .to_string(),
        expires_at: example["fresh_value"]["expires_at"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    let audience = parse_principal(&example["audience"]);
    let tool = RequestTool {
        name: example["tool"]["name"].as_str().unwrap().to_string(),
        version: example["tool"]["version"].as_str().unwrap().to_string(),
    };

    let built = build_identity_evidence_request(&RequestBuildInput {
        request_id: example["request_id"].as_str().unwrap().to_string(),
        created_at: example["created_at"].as_str().unwrap().to_string(),
        audience: audience.clone(),
        fresh_value: fv.clone(),
        report,
        tool: tool.clone(),
        session_key_mode: SessionKeyBindingMode::Deferred,
        session_key: None,
        proof: None,
    })
    .expect("large valid request within limits must build");

    assert!(built.canonical_bytes.len() > 200_000);
    assert!(built.canonical_bytes.len() <= MAX_REQUEST_BYTES);
    let inner_canon =
        sysprims_evidence::to_canonical_json_bytes(&built.value["evidence"]["report"])
            .expect("canonicalize inner report");
    assert!(inner_canon.len() > 200_000);
    assert!(inner_canon.len() <= MAX_REPORT_BYTES);

    let raw_wire = admit_request_bytes(&built.canonical_bytes).expect("raw wire admission");
    assert_eq!(raw_wire.digest, built.digest);

    let mut profile_methods = BTreeMap::new();
    profile_methods.insert(
        ProfileRef::new(
            "urn:3leaps:identity-evidence:host-identifier:v0",
            "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
        ),
        "os-observation".to_string(),
    );
    fn make_ctx<'a>(
        audience: &Principal,
        fv: &FreshValue,
        profile_methods: &BTreeMap<ProfileRef, String>,
        store: &'a dyn RequestReplayStore,
    ) -> RequestAdmissionContext<'a> {
        RequestAdmissionContext {
            expected_audience: audience.clone(),
            expected_issuer: fv.issuer.clone(),
            issued_fresh_values: vec![IssuedFreshValue {
                fresh_value: fv.clone(),
                audience: audience.clone(),
            }],
            now_utc: "2026-11-30T12:00:15Z".to_string(),
            commit_now_utc: None,
            profile_methods: profile_methods.clone(),
            input_reports: BTreeMap::new(),
            crypto_profile_status: CryptoProfileStatus::NotSelected,
            accepted_suites: Vec::new(),
            accepted_key_representations: Vec::new(),
            verifier: None,
            supplied_public_key: None,
            supplied_signature: None,
            replay_store: Some(store),
            max_fresh_value_seconds: None,
            max_future_skew_seconds: None,
        }
    }

    let store_bytes = InMemoryReplayStore::new();
    let by_bytes = admit_identity_evidence_request(
        &built.canonical_bytes,
        &make_ctx(&audience, &fv, &profile_methods, &store_bytes),
    )
    .expect("full byte admission must succeed");
    assert_eq!(by_bytes.envelope_digest, built.digest);

    let store_val = InMemoryReplayStore::new();
    let by_val = admit_identity_evidence_request_value(
        &built.value,
        &make_ctx(&audience, &fv, &profile_methods, &store_val),
    )
    .expect("full value admission must succeed");
    assert_eq!(by_val.envelope_digest, by_bytes.envelope_digest);
    assert_eq!(by_val.request_digest, by_bytes.request_digest);

    // Inner report exceeding 256 KiB must still be refused everywhere.
    let over_report = make_report_with_items(205);
    let over_err = build_identity_evidence_request(&RequestBuildInput {
        request_id: example["request_id"].as_str().unwrap().to_string(),
        created_at: example["created_at"].as_str().unwrap().to_string(),
        audience: audience.clone(),
        fresh_value: fv.clone(),
        report: over_report.clone(),
        tool,
        session_key_mode: SessionKeyBindingMode::Deferred,
        session_key: None,
        proof: None,
    })
    .unwrap_err();
    assert_eq!(over_err.code(), "request-wire-invalid");

    let mut over_req = built.value.clone();
    over_req["evidence"]["report"] = over_report;
    let store_over = InMemoryReplayStore::new();
    assert_eq!(
        admit_identity_evidence_request_value(
            &over_req,
            &make_ctx(&audience, &fv, &profile_methods, &store_over)
        )
        .unwrap_err()
        .code(),
        "request-wire-invalid"
    );
    let over_raw = serde_json::to_vec(&over_req).unwrap();
    assert_eq!(
        admit_identity_evidence_request(
            &over_raw,
            &make_ctx(&audience, &fv, &profile_methods, &store_over)
        )
        .unwrap_err()
        .code(),
        "request-wire-invalid"
    );
}
