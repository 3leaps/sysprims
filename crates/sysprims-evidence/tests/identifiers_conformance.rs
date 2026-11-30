// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sysprims_evidence::{
    build_observation_only_report_envelope, compare_host_identifiers, derive_host_composite,
    derive_host_declaration, derive_host_source_token, derive_observed_host_source,
    derive_process_declaration, derive_process_identifier, to_canonical_json_bytes, to_uuid_v8,
    validate_host_source_value, validate_identifier_report_admission, validate_namespace,
    HostCompareCode, HostCompareOutcome, HostComparePolicy, HostCompareSide,
    HostDeclarationProperties, HostScopeDescriptor, HostSource, IdentifierRefusal,
    ProcessDeclarationProperties, ProcessIdentifierInput, ProfileRef, ReportProducer,
    SourceFileKind, HOST_DECLARATION_PROFILE_ID, HOST_IDENTIFIER_PROFILE_ID,
    PROCESS_DECLARATION_PROFILE_ID, PROCESS_IDENTIFIER_PROFILE_ID, START_IDENTITY_PROFILE_REVISION,
};

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/identity-evidence-v0/profiles")
}

fn read_json(rel: &str) -> Value {
    let path = corpus_root().join(rel);
    serde_json::from_slice(&fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"))).unwrap()
}

#[test]
fn host_identifier_vectors_pass() {
    let doc = read_json("host-identifier/vectors.json");

    // 1. Per-source derivation vectors
    for v in doc["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let got = derive_host_source_token(
            v["namespace"].as_str().unwrap(),
            v["derivation_id"].as_str().unwrap(),
            v["source"].as_str().unwrap(),
            v["canonical_value"].as_str().unwrap(),
        )
        .unwrap_or_else(|e| panic!("vector {id} failed: {e}"));
        assert_eq!(got, v["expected_value"].as_str().unwrap(), "vector {id}");
    }

    // 2. Composite vectors (including privilege invariance & never-degraded)
    for v in doc["composite_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let ns = v["namespace"].as_str().unwrap();
        let pf = v["platform_family"].as_str().unwrap();
        let mut observed = BTreeMap::new();
        for (k, val) in v["observed_sources"].as_object().unwrap() {
            let src = HostSource::from_slug(k).unwrap_or_else(|| panic!("unknown source {k}"));
            observed.insert(src, val.as_str().unwrap().to_string());
        }
        let res = derive_host_composite(ns, pf, &observed);
        if v["expected_emitted"].as_bool().unwrap() {
            let ident = res.unwrap_or_else(|e| panic!("composite {id} failed: {e}"));
            assert_eq!(ident.value, v["expected_value"].as_str().unwrap(), "{id}");
            assert_eq!(
                ident.stability,
                v["expected_stability"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                ident.clone_behavior,
                v["expected_clone_behavior"].as_str().unwrap(),
                "{id}"
            );
            // Established observed composite converts to HostScopeDescriptor
            let scope = ident.to_host_scope().expect("established host scope");
            assert_eq!(scope.value, ident.value);
        } else {
            let err = res.expect_err(&format!("composite {id} must refuse"));
            assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
        }
    }

    // 3. UUIDv8 vectors + negative controls
    for v in doc["uuid_v8_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let got = to_uuid_v8(v["sha256_value"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("uuid_v8 {id} failed: {e}"));
        assert_eq!(got, v["expected_uuid_v8"].as_str().unwrap(), "{id}");
    }
    for bad in [
        "",
        "not-a-digest",
        "sha256:51DE5B5990A6C8ED0A0A041EF6598281EC21EA2D4E5D3C8AAB56C6E681E106D2",
        "sha256:51de5b59",
        "51de5b59-90a6-88ed-8a0a-041ef6598281",
    ] {
        let err = to_uuid_v8(bad).expect_err(&format!("must reject {bad:?}"));
        assert_eq!(err, IdentifierRefusal::InvalidSha256Value);
    }

    // 4. Source validation vectors (including deny-list & file_kind)
    for v in doc["source_validation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let src = HostSource::from_slug(v["source"].as_str().unwrap()).unwrap();
        let raw = v["raw"].as_str().unwrap();
        let fk = SourceFileKind::from_slug(v["file_kind"].as_str().unwrap());
        let res = validate_host_source_value(src, raw, fk);
        if v["expected_ok"].as_bool().unwrap() {
            let canon = res.unwrap_or_else(|e| panic!("source vector {id} failed: {e}"));
            assert_eq!(canon, v["expected_canonical"].as_str().unwrap(), "{id}");
        } else {
            let err = res.expect_err(&format!("source vector {id} must refuse"));
            assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
            // Raw value must never leak into error text (except the literal
            // "uninitialized" token whose normative reason code is "uninitialized").
            if raw.trim() != "uninitialized" {
                assert!(
                    !err.to_string().contains(raw.trim()) || raw.trim().is_empty(),
                    "raw value leaked in error for {id}"
                );
            }
        }
    }

    // 5. Namespace validation vectors
    for v in doc["namespace_validation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let ns = v["namespace"].as_str().unwrap();
        let res = validate_namespace(ns);
        assert!(!v["expected_ok"].as_bool().unwrap());
        let err = res.expect_err(&format!("namespace vector {id} must refuse"));
        assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
    }
}

#[test]
fn host_declaration_vectors_pass() {
    let doc = read_json("host-declaration/vectors.json");
    for v in doc["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let ns = v["namespace"].as_str().unwrap();
        let props: HostDeclarationProperties =
            serde_json::from_value(v["declared_properties"].clone()).unwrap();
        let res = derive_host_declaration(ns, &props);
        if v["expected_ok"].as_bool().unwrap() {
            let (ident, jcs) = res.unwrap_or_else(|e| panic!("host-decl {id} failed: {e}"));
            if let Some(exp_jcs) = v.get("expected_jcs").and_then(Value::as_str) {
                assert_eq!(std::str::from_utf8(&jcs).unwrap(), exp_jcs, "{id} jcs");
            }
            assert_eq!(ident.value, v["expected_value"].as_str().unwrap(), "{id}");
            assert_eq!(
                ident.stability,
                v["expected_stability"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                ident.clone_behavior,
                v["expected_clone_behavior"].as_str().unwrap(),
                "{id}"
            );
        } else {
            let err = res.expect_err(&format!("host-decl {id} must refuse"));
            assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
        }
    }
}

#[test]
fn process_identifier_vectors_pass() {
    let doc = read_json("process-identifier/vectors.json");
    for v in doc["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let pf = v["platform_family"].as_str().unwrap();
        let host_scope: HostScopeDescriptor =
            serde_json::from_value(v["host_scope"].clone()).unwrap();
        let pid_ns_raw = v["pid_numbering_namespace"].as_str().unwrap();
        let (pid_ns_status, pid_ns_val) = if pf == "macos" || pf == "windows" {
            ("unsupported".to_string(), None)
        } else {
            ("observed".to_string(), Some(pid_ns_raw.to_string()))
        };
        let input = ProcessIdentifierInput {
            platform_family: pf.to_string(),
            namespace: v["namespace"].as_str().unwrap().to_string(),
            derivation_id: v["derivation_id"].as_str().unwrap().to_string(),
            host_scope,
            boot_id_status: "observed".to_string(),
            boot_id: Some(v["boot_id"].as_str().unwrap().to_string()),
            pid_numbering_namespace_status: pid_ns_status,
            pid_numbering_namespace: pid_ns_val,
            pid: v["pid"].as_str().unwrap().to_string(),
            observer_time_namespace_status: v["observer_time_namespace_status"]
                .as_str()
                .unwrap()
                .to_string(),
            observer_time_namespace_value: v["observer_time_namespace_value"]
                .as_str()
                .map(ToString::to_string),
            start_identity_status: "observed".to_string(),
            start_identity_profile: ProfileRef::new(
                v["start_identity_profile_id"].as_str().unwrap(),
                START_IDENTITY_PROFILE_REVISION,
            ),
            raw_start_ticks: Some(v["raw_start_ticks"].as_str().unwrap().to_string()),
        };
        let res = derive_process_identifier(&input);
        if v["expected_ok"].as_bool().unwrap() {
            let ident = res.unwrap_or_else(|e| panic!("proc-id {id} failed: {e}"));
            assert_eq!(
                ident.projected_start_identity,
                v["expected_projected_start_identity"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(ident.value, v["expected_value"].as_str().unwrap(), "{id}");
        } else {
            let err = res.expect_err(&format!("proc-id {id} must refuse"));
            assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
        }
    }
}

#[test]
fn process_declaration_vectors_pass() {
    let doc = read_json("process-declaration/vectors.json");
    for v in doc["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let ns = v["namespace"].as_str().unwrap();
        let props: ProcessDeclarationProperties =
            serde_json::from_value(v["declared_properties"].clone()).unwrap();
        let res = derive_process_declaration(ns, &props);
        if v["expected_ok"].as_bool().unwrap() {
            let (ident, jcs) = res.unwrap_or_else(|e| panic!("proc-decl {id} failed: {e}"));
            if let Some(exp_jcs) = v.get("expected_jcs").and_then(Value::as_str) {
                assert_eq!(std::str::from_utf8(&jcs).unwrap(), exp_jcs, "{id} jcs");
            }
            assert_eq!(ident.value, v["expected_value"].as_str().unwrap(), "{id}");
            assert_eq!(
                ident.stability,
                v["expected_stability"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                ident.clone_behavior,
                v["expected_clone_behavior"].as_str().unwrap(),
                "{id}"
            );
        } else {
            let err = res.expect_err(&format!("proc-decl {id} must refuse"));
            assert_eq!(err.as_str(), v["expected_reason"].as_str().unwrap(), "{id}");
        }
    }
}

#[test]
fn host_comparison_cases_pass() {
    let doc = read_json("host-identifier/comparison-cases.json");
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let baseline: HostCompareSide = serde_json::from_value(c["baseline"].clone()).unwrap();
        let candidate: HostCompareSide = serde_json::from_value(c["candidate"].clone()).unwrap();
        let policy: HostComparePolicy = serde_json::from_value(c["policy"].clone()).unwrap();
        let verdict = compare_host_identifiers(&baseline, &candidate, &policy);
        assert_eq!(
            verdict.outcome.as_str(),
            c["expected_outcome"].as_str().unwrap(),
            "case {id} outcome"
        );
        assert_eq!(
            verdict.code.as_str(),
            c["expected_code"].as_str().unwrap(),
            "case {id} code"
        );
    }
}

#[test]
fn negative_controls_and_boundaries() {
    // Weak observed source (container-id, stability: process) cannot become HostScope.
    let weak = derive_observed_host_source(
        "example.test/hosts",
        HostSource::ContainerId,
        &"a".repeat(64),
    )
    .unwrap();
    assert_eq!(
        weak.to_host_scope().unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );

    // Raw sentinel never appears in canonical JSON of an ObservedHostIdentifier.
    let sentinel = "0123456789abcdef0123456789abcdef";
    let obs =
        derive_observed_host_source("example.test/hosts", HostSource::MachineId, sentinel).unwrap();
    let canon = obs.to_canonical_json_bytes().unwrap();
    assert!(!std::str::from_utf8(&canon).unwrap().contains(sentinel));

    // compare_host_identifiers rejects UUIDv8 passed in place of sha256: digest.
    let uuid_v8 = obs.to_uuid_v8().unwrap();
    let side = HostCompareSide {
        method: "os-observation".to_string(),
        format_profile: Some(HOST_IDENTIFIER_PROFILE_ID.to_string()),
        namespace: "example.test/hosts".to_string(),
        derivation_id: obs.derivation.id.clone(),
        derivation_revision: obs.derivation.revision.clone(),
        value: Some(uuid_v8),
        sources: vec!["machine-id".to_string()],
        stability: "installation".to_string(),
        clone_behavior: "copyable".to_string(),
        boot_id: None,
        status: "observed".to_string(),
    };
    let policy = HostComparePolicy {
        allowed_clone_behaviors: Some(vec!["copyable".to_string()]),
        require_established_stability: Some(true),
    };
    let v = compare_host_identifiers(&side, &side, &policy);
    assert_eq!(v.outcome, HostCompareOutcome::Insufficient);
    assert_eq!(v.code, HostCompareCode::SourceUnavailable);

    // Report admission refuses smuggled evaluator, non-empty assessments, and method confusion.
    let mut good = build_observation_only_report_envelope(
        "rep-001",
        "2026-11-30T12:00:00Z",
        &ReportProducer {
            name: "sysprims".to_string(),
            version: "0.5.2".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        json!({"kind": "os-installation"}),
        vec![],
        vec![json!({
            "id": "ev-1",
            "method": "os-observation",
            "format_profile": {"id": HOST_IDENTIFIER_PROFILE_ID, "revision": "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076"}
        })],
    );
    validate_identifier_report_admission(&good, HOST_IDENTIFIER_PROFILE_ID).unwrap();
    assert!(!to_canonical_json_bytes(&good).unwrap().is_empty());

    // Method confusion: host-identifier report presented as host-declaration (and reverse)
    assert_eq!(
        validate_identifier_report_admission(&good, HOST_DECLARATION_PROFILE_ID).unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );
    assert_eq!(
        validate_identifier_report_admission(&good, PROCESS_IDENTIFIER_PROFILE_ID).unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );
    assert_eq!(
        validate_identifier_report_admission(&good, PROCESS_DECLARATION_PROFILE_ID).unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );

    // Smuggled evaluator
    good.as_object_mut()
        .unwrap()
        .insert("evaluator".to_string(), json!({"name": "rogue"}));
    assert_eq!(
        validate_identifier_report_admission(&good, HOST_IDENTIFIER_PROFILE_ID).unwrap_err(),
        IdentifierRefusal::ObservationOnlyViolation
    );
    good.as_object_mut().unwrap().remove("evaluator");

    // Smuggled assessment
    good.as_object_mut()
        .unwrap()
        .insert("assessments".to_string(), json!([{"claim": "declared"}]));
    assert_eq!(
        validate_identifier_report_admission(&good, HOST_IDENTIFIER_PROFILE_ID).unwrap_err(),
        IdentifierRefusal::ObservationOnlyViolation
    );
}
