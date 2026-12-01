// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sysprims_evidence::{
    build_observation_only_report_envelope, canonical_sha256_value, compare_host_identifiers,
    derive_host_composite, derive_host_declaration, derive_host_source_token,
    derive_observed_host_source, derive_process_declaration, derive_process_identifier,
    necessary_conditions, parse_host_declaration_properties, parse_process_declaration_properties,
    to_canonical_json_bytes, to_uuid_v8, validate_host_source_value,
    validate_identifier_report_admission, validate_namespace, validate_report_shape,
    HostCompareCode, HostCompareOutcome, HostComparePolicy, HostCompareSide,
    HostDeclarationProperties, HostScopeDescriptor, HostSource, IdentifierRefusal,
    ProcessDeclarationProperties, ProcessIdentifierInput, ProfileRef, ReportProducer,
    SourceFileKind, SourceValidationRefusal, HOST_DECLARATION_DERIVATION_ID,
    HOST_DECLARATION_PROFILE_ID, HOST_DECLARATION_PROFILE_REVISION, HOST_IDENTIFIER_PROFILE_ID,
    HOST_IDENTIFIER_PROFILE_REVISION, PROCESS_DECLARATION_PROFILE_ID,
    PROCESS_IDENTIFIER_PROFILE_ID, START_IDENTITY_PROFILE_REVISION,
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

    // Report admission enforces report.schema.json, necessary_conditions, pinned revision,
    // payload schema, descriptor/digest/identifier binding, and observation-only invariants.
    let mut comp_map = BTreeMap::new();
    comp_map.insert(HostSource::MachineId, sentinel.to_string());
    let comp = derive_host_composite("example.test/hosts", "linux", &comp_map).unwrap();
    let host_payload = json!({
        "profile": {
            "id": HOST_IDENTIFIER_PROFILE_ID,
            "revision": HOST_IDENTIFIER_PROFILE_REVISION,
        },
        "observed_at": "2026-11-30T12:00:00Z",
        "namespace": "example.test/hosts",
        "platform_family": "linux",
        "host_subject_kind": "os-installation",
        "sources": [{
            "source": "machine-id",
            "tier": "base",
            "status": "observed",
            "identifier_ref": "id-src"
        }],
        "composite": {
            "status": "observed",
            "identifier_ref": "id-comp",
            "sources": ["machine-id"]
        },
        "continuity": {
            "boot_id": {
                "status": "observed",
                "value": "550e8400-e29b-41d4-a716-446655440000"
            }
        },
        "collector": {
            "name": "sysprims",
            "version": "0.5.2"
        }
    });
    let host_payload_digest = canonical_sha256_value(&host_payload).unwrap();
    let mut good = build_observation_only_report_envelope(
        "rep-001",
        "2026-11-30T12:00:00Z",
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![json!({"id": "subj-host", "kind": "os-installation"})],
        vec![
            json!({
                "id": "id-src",
                "subject_ref": "subj-host",
                "namespace": obs.namespace,
                "value": obs.value,
                "derivation": {"id": obs.derivation.id, "revision": obs.derivation.revision},
                "stability": obs.stability,
                "clone_behavior": obs.clone_behavior,
            }),
            json!({
                "id": "id-comp",
                "subject_ref": "subj-host",
                "namespace": comp.namespace,
                "value": comp.value,
                "derivation": {"id": comp.derivation.id, "revision": comp.derivation.revision},
                "stability": comp.stability,
                "clone_behavior": comp.clone_behavior,
            }),
        ],
        vec![json!({
            "id": "ev-1",
            "subject_ref": "subj-host",
            "method": "os-observation",
            "source": "linux-host-observer",
            "collector": "sysprims",
            "collected_at": "2026-11-30T12:00:00Z",
            "format_profile": {
                "id": HOST_IDENTIFIER_PROFILE_ID,
                "revision": HOST_IDENTIFIER_PROFILE_REVISION
            },
            "digest": host_payload_digest,
        })],
    );
    validate_report_shape(&good).unwrap();
    necessary_conditions(&good, None).unwrap();
    validate_identifier_report_admission(&good, &host_payload, HOST_IDENTIFIER_PROFILE_ID).unwrap();
    assert!(!to_canonical_json_bytes(&good).unwrap().is_empty());

    // Method confusion: host-identifier report presented as declaration or process
    assert_eq!(
        validate_identifier_report_admission(&good, &host_payload, HOST_DECLARATION_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );
    assert_eq!(
        validate_identifier_report_admission(&good, &host_payload, PROCESS_IDENTIFIER_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );
    assert_eq!(
        validate_identifier_report_admission(&good, &host_payload, PROCESS_DECLARATION_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );

    // Payload-type confusion (GR-01): declaration payload labeled with host-identifier descriptor
    let decl_props = HostDeclarationProperties {
        platform: "linux".to_string(),
        host_name: "node-1".to_string(),
        account_or_project: None,
        region: None,
        labels: None,
    };
    let (decl_id, _) = derive_host_declaration("example.test/hosts", &decl_props).unwrap();
    let decl_payload = json!({
        "profile": {
            "id": HOST_DECLARATION_PROFILE_ID,
            "revision": HOST_DECLARATION_PROFILE_REVISION,
        },
        "declared_at": "2026-11-30T12:00:00Z",
        "namespace": "example.test/hosts",
        "identifier_ref": "id-decl",
        "derivation": {
            "id": HOST_DECLARATION_DERIVATION_ID,
            "revision": HOST_DECLARATION_PROFILE_REVISION,
        },
        "declared_properties": {
            "platform": "linux",
            "host_name": "node-1"
        },
        "collector": {
            "name": "ops",
            "version": "1.0.0",
            "role": "operator-side"
        },
        "subject_note": "operator entry"
    });
    let decl_digest = canonical_sha256_value(&decl_payload).unwrap();
    let spoofed_report = build_observation_only_report_envelope(
        "rep-spoof",
        "2026-11-30T12:00:00Z",
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![json!({"id": "subj-host", "kind": "os-installation"})],
        vec![json!({
            "id": "id-decl",
            "subject_ref": "subj-host",
            "namespace": decl_id.namespace,
            "value": decl_id.value,
            "derivation": {"id": decl_id.derivation.id, "revision": decl_id.derivation.revision},
            "stability": decl_id.stability,
            "clone_behavior": decl_id.clone_behavior,
        })],
        vec![json!({
            "id": "ev-1",
            "subject_ref": "subj-host",
            "method": "os-observation",
            "source": "linux-host-observer",
            "collector": "sysprims",
            "collected_at": "2026-11-30T12:00:00Z",
            "format_profile": {
                "id": HOST_IDENTIFIER_PROFILE_ID,
                "revision": HOST_IDENTIFIER_PROFILE_REVISION
            },
            "digest": decl_digest,
        })],
    );
    assert!(validate_identifier_report_admission(
        &spoofed_report,
        &decl_payload,
        HOST_IDENTIFIER_PROFILE_ID
    )
    .is_err());

    // Digest mismatch rejected
    let mut bad_digest_payload = host_payload.clone();
    bad_digest_payload["observed_at"] = json!("2026-11-30T12:00:01Z");
    assert_eq!(
        validate_identifier_report_admission(
            &good,
            &bad_digest_payload,
            HOST_IDENTIFIER_PROFILE_ID
        )
        .unwrap_err(),
        IdentifierRefusal::DigestMismatch
    );

    // Wrong pinned revision rejected
    let mut wrong_rev_report = good.clone();
    wrong_rev_report["evidence"][0]["format_profile"]["revision"] =
        json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    assert_eq!(
        validate_identifier_report_admission(
            &wrong_rev_report,
            &host_payload,
            HOST_IDENTIFIER_PROFILE_ID
        )
        .unwrap_err(),
        IdentifierRefusal::MethodMismatch
    );

    // Smuggled evaluator
    good.as_object_mut()
        .unwrap()
        .insert("evaluator".to_string(), json!({"name": "rogue"}));
    assert_eq!(
        validate_identifier_report_admission(&good, &host_payload, HOST_IDENTIFIER_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::ObservationOnlyViolation
    );
    good.as_object_mut().unwrap().remove("evaluator");

    // Smuggled assessment
    good.as_object_mut()
        .unwrap()
        .insert("assessments".to_string(), json!([{"claim": "declared"}]));
    assert_eq!(
        validate_identifier_report_admission(&good, &host_payload, HOST_IDENTIFIER_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::ObservationOnlyViolation
    );
}

#[test]
fn review_regressions_gr02_through_gr07() {
    // GR-02: comparator rejects non-os-observation methods and unrelated format_profiles
    let sentinel = "0123456789abcdef0123456789abcdef";
    let obs =
        derive_observed_host_source("example.test/hosts", HostSource::MachineId, sentinel).unwrap();
    let base_side = HostCompareSide {
        method: "os-observation".to_string(),
        format_profile: Some(HOST_IDENTIFIER_PROFILE_ID.to_string()),
        namespace: "example.test/hosts".to_string(),
        derivation_id: obs.derivation.id.clone(),
        derivation_revision: obs.derivation.revision.clone(),
        value: Some(obs.value.clone()),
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
    for bad_method in ["authority-statement", "", "enrollment"] {
        let mut bad = base_side.clone();
        bad.method = bad_method.to_string();
        let v = compare_host_identifiers(&base_side, &bad, &policy);
        assert_eq!(v.outcome, HostCompareOutcome::Insufficient);
        assert_eq!(v.code, HostCompareCode::MethodNotComparable);
    }
    let mut bad_prof = base_side.clone();
    bad_prof.format_profile = Some("urn:example:other-profile:v0".to_string());
    let v = compare_host_identifiers(&base_side, &bad_prof, &policy);
    assert_eq!(v.outcome, HostCompareOutcome::Insufficient);
    assert_eq!(v.code, HostCompareCode::MethodNotComparable);

    // GR-03: empty labels map vs absent labels map produce distinct JCS bytes and digests
    let props_absent = HostDeclarationProperties {
        platform: "linux".to_string(),
        host_name: "node-1".to_string(),
        account_or_project: None,
        region: None,
        labels: None,
    };
    let props_empty_labels = HostDeclarationProperties {
        platform: "linux".to_string(),
        host_name: "node-1".to_string(),
        account_or_project: None,
        region: None,
        labels: Some(BTreeMap::new()),
    };
    let (id_absent, jcs_absent) =
        derive_host_declaration("example.test/hosts", &props_absent).unwrap();
    let (id_empty, jcs_empty) =
        derive_host_declaration("example.test/hosts", &props_empty_labels).unwrap();
    assert_ne!(jcs_absent, jcs_empty);
    assert_ne!(id_absent.value, id_empty.value);
    assert!(std::str::from_utf8(&jcs_empty)
        .unwrap()
        .contains("\"labels\":{}"));

    // GR-04: composite derivation validates source values rather than trusting map presence
    for unusable in [
        "",
        "00000000000000000000000000000000",
        "ffffffffffffffffffffffffffffffff",
        "uninitialized",
    ] {
        let mut m = BTreeMap::new();
        m.insert(HostSource::MachineId, unusable.to_string());
        assert_eq!(
            derive_host_composite("example.test/hosts", "linux", &m).unwrap_err(),
            IdentifierRefusal::BaseTierSourceUnavailable
        );
    }
    let mut mac_bad = BTreeMap::new();
    mac_bad.insert(
        HostSource::IoPlatformUuid,
        "To Be Filled By O.E.M.".to_string(),
    );
    assert_eq!(
        derive_host_composite("example.test/hosts", "macos", &mac_bad).unwrap_err(),
        IdentifierRefusal::BaseTierSourceUnavailable
    );

    // GR-05: closed declaration decoding rejects unknown keys, explicit nulls, and >256 scalars
    assert_eq!(
        parse_host_declaration_properties(
            br#"{"platform":"linux","host_name":"n1","extra":"bad"}"#
        )
        .unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    assert_eq!(
        parse_host_declaration_properties(
            br#"{"platform":"linux","host_name":"n1","region":null}"#
        )
        .unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    assert_eq!(
        parse_host_declaration_properties(
            br#"{"platform":"linux","host_name":"n1","labels":null}"#
        )
        .unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    assert_eq!(
        parse_process_declaration_properties(
            br#"{"workload_name":"w","incarnation_ref":"i","unknown":1}"#
        )
        .unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    assert_eq!(
        parse_process_declaration_properties(
            br#"{"workload_name":"w","incarnation_ref":"i","started_at":null}"#
        )
        .unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    let ok_256 = "a".repeat(256);
    let bad_257 = "a".repeat(257);
    let ok_host = HostDeclarationProperties {
        platform: "linux".to_string(),
        host_name: ok_256.clone(),
        account_or_project: None,
        region: None,
        labels: None,
    };
    assert!(derive_host_declaration("example.test/hosts", &ok_host).is_ok());
    let bad_host = HostDeclarationProperties {
        platform: "linux".to_string(),
        host_name: bad_257.clone(),
        account_or_project: None,
        region: None,
        labels: None,
    };
    assert_eq!(
        derive_host_declaration("example.test/hosts", &bad_host).unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );
    let bad_proc = ProcessDeclarationProperties {
        workload_name: bad_257,
        incarnation_ref: "inc-1".to_string(),
        host_identifier_ref: None,
        started_at: None,
        labels: None,
    };
    assert_eq!(
        derive_process_declaration("example.test/procs", &bad_proc).unwrap_err(),
        IdentifierRefusal::InvalidDeclaredProperty
    );

    // GR-07: Unicode U+0130 is not ASCII-folded to 'i' in placeholder check -> malformed
    assert_eq!(
        validate_host_source_value(
            HostSource::DmiProductUuid,
            "not spec\u{0130}fied",
            SourceFileKind::Regular
        )
        .unwrap_err(),
        SourceValidationRefusal::Malformed
    );
}

#[test]
fn review_round2_examples_and_strict_binding() {
    use sysprims_evidence::{
        validate_host_declaration_payload, validate_host_identifier_payload,
        validate_process_declaration_payload, validate_process_identifier_payload,
        HOST_IDENTIFIER_PROFILE_REVISION, PROCESS_IDENTIFIER_DERIVATION_ID,
        PROCESS_IDENTIFIER_PROFILE_REVISION,
    };

    // All 4 vendored Crucible v0.2.15 evidence.example.json payloads pass validation.
    let host_ex = read_json("host-identifier/evidence.example.json");
    validate_host_identifier_payload(&host_ex).unwrap();

    let host_decl_ex = read_json("host-declaration/evidence.example.json");
    validate_host_declaration_payload(&host_decl_ex).unwrap();

    let proc_ex = read_json("process-identifier/evidence.example.json");
    let derived_proc = validate_process_identifier_payload(&proc_ex)
        .unwrap()
        .expect("linux process example carries identifier_ref");
    assert!(derived_proc.projected_start_identity.contains(";ticks="));

    let proc_decl_ex = read_json("process-declaration/evidence.example.json");
    validate_process_declaration_payload(&proc_decl_ex).unwrap();

    // Linux process payload with host-boottime;ticks=<u64> when time_namespace is not-present
    let mut proc_boottime = proc_ex.clone();
    proc_boottime["observer"]["time_namespace"] = json!({
        "status": "not-present",
        "reason": "kernel-without-time-ns"
    });
    proc_boottime["process"]["start_identity"]["value"] = json!("host-boottime;ticks=987654321");
    let derived_bt = validate_process_identifier_payload(&proc_boottime)
        .unwrap()
        .unwrap();
    assert_eq!(
        derived_bt.projected_start_identity,
        "host-boottime;ticks=987654321"
    );

    // Reject colon syntax and bare digits in Linux process payload
    let mut proc_colon = proc_ex.clone();
    proc_colon["process"]["start_identity"]["value"] = json!("timens:0:4:4026531834:987654321");
    assert_eq!(
        validate_process_identifier_payload(&proc_colon).unwrap_err(),
        IdentifierRefusal::ClockDomainMismatch
    );
    let mut proc_bare = proc_ex.clone();
    proc_bare["process"]["start_identity"]["value"] = json!("987654321");
    assert_eq!(
        validate_process_identifier_payload(&proc_bare).unwrap_err(),
        IdentifierRefusal::UnprojectedTimeNamespace
    );

    // Reject duplicate keys (top-level and labels) and lone UTF-16 surrogates in declaration bytes
    for bad in [
        br#"{"platform":"linux","host_name":"a","host_name":"b"}"#.as_slice(),
        br#"{"platform":"linux","host_name":"a","labels":{"k":"1","k":"2"}}"#.as_slice(),
        br#"{"platform":"linux","host_name":"bad\ud800"}"#.as_slice(),
    ] {
        assert_eq!(
            parse_host_declaration_properties(bad).unwrap_err(),
            IdentifierRefusal::InvalidDeclaredProperty
        );
    }
    for bad in [
        br#"{"workload_name":"w","workload_name":"w2","incarnation_ref":"i"}"#.as_slice(),
        br#"{"workload_name":"w","incarnation_ref":"i","labels":{"k":"1","k":"2"}}"#.as_slice(),
        br#"{"workload_name":"w\ud800","incarnation_ref":"i"}"#.as_slice(),
    ] {
        assert_eq!(
            parse_process_declaration_properties(bad).unwrap_err(),
            IdentifierRefusal::InvalidDeclaredProperty
        );
    }

    // Reject host-declaration derivation relabeled as established HostScope in derive_process_identifier
    let bad_proc_input = ProcessIdentifierInput {
        platform_family: "linux".to_string(),
        namespace: "example.test/procs".to_string(),
        derivation_id: PROCESS_IDENTIFIER_DERIVATION_ID.to_string(),
        host_scope: HostScopeDescriptor {
            namespace: "example.test/hosts".to_string(),
            value: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
            derivation: ProfileRef::new(
                HOST_DECLARATION_DERIVATION_ID,
                HOST_DECLARATION_PROFILE_REVISION,
            ),
            stability: "device".to_string(),
            clone_behavior: "device-bound".to_string(),
        },
        boot_id_status: "observed".to_string(),
        boot_id: Some("550e8400-e29b-41d4-a716-446655440000".to_string()),
        pid_numbering_namespace_status: "observed".to_string(),
        pid_numbering_namespace: Some("pidns:0:4:4026531836".to_string()),
        pid: "1234".to_string(),
        observer_time_namespace_status: "observed".to_string(),
        observer_time_namespace_value: Some("timens:0:4:4026531834".to_string()),
        start_identity_status: "observed".to_string(),
        start_identity_profile: ProfileRef::new(
            "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat-timens-scoped:v0",
            START_IDENTITY_PROFILE_REVISION,
        ),
        raw_start_ticks: Some("987654321".to_string()),
    };
    assert_eq!(
        derive_process_identifier(&bad_proc_input).unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );

    // Reject mismatched source tier and wrong composite basis in host-identifier payload
    let mut bad_tier = host_ex.clone();
    bad_tier["sources"][0]["tier"] = json!("elevated");
    assert_eq!(
        validate_host_identifier_payload(&bad_tier).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );
    let mut bad_basis = host_ex.clone();
    bad_basis["composite"]["sources"] = json!(["dmi-product-uuid"]);
    assert_eq!(
        validate_host_identifier_payload(&bad_basis).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );

    // Probe-only process payload cannot claim an identifier via evidence.identifier_ref
    let mut probe_only = proc_ex.clone();
    probe_only.as_object_mut().unwrap().remove("identifier_ref");
    let probe_digest = canonical_sha256_value(&probe_only).unwrap();
    let proc_subj = probe_only["process"]["subject_ref"].as_str().unwrap();
    let probe_report = build_observation_only_report_envelope(
        "rep-probe",
        probe_only["observed_at"].as_str().unwrap(),
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![
            json!({"id": "host-1", "kind": "os-installation"}),
            json!({"id": proc_subj, "kind": "process"}),
        ],
        vec![
            json!({
                "id": "id-host-1",
                "subject_ref": "host-1",
                "namespace": probe_only["host_scope"]["namespace"],
                "value": probe_only["host_scope"]["value"],
                "derivation": probe_only["host_scope"]["derivation"],
                "stability": probe_only["host_scope"]["stability"],
                "clone_behavior": probe_only["host_scope"]["clone_behavior"],
            }),
            json!({
                "id": "id-smuggled",
                "subject_ref": proc_subj,
                "namespace": probe_only["namespace"],
                "value": derived_proc.value,
                "derivation": {
                    "id": PROCESS_IDENTIFIER_DERIVATION_ID,
                    "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
                },
                "stability": "process",
                "clone_behavior": "unknown",
            }),
        ],
        vec![json!({
            "id": "ev-proc",
            "subject_ref": proc_subj,
            "identifier_ref": "id-smuggled",
            "method": "os-observation",
            "source": "linux-proc-observer",
            "collector": "sysprims",
            "collected_at": probe_only["observed_at"],
            "format_profile": {
                "id": PROCESS_IDENTIFIER_PROFILE_ID,
                "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
            },
            "digest": probe_digest,
        })],
    );
    assert_eq!(
        validate_identifier_report_admission(
            &probe_report,
            &probe_only,
            PROCESS_IDENTIFIER_PROFILE_ID
        )
        .unwrap_err(),
        IdentifierRefusal::IdentifierBindingMismatch
    );

    // Round 3 regressions:
    // (1) Windows observed reserved source and Linux cross-OS source refused (GR-17)
    let mut win_obs = host_ex.clone();
    win_obs["platform_family"] = json!("windows");
    win_obs["sources"] = json!([{
        "source": "machine-guid",
        "tier": "reserved",
        "status": "observed",
        "identifier_ref": "id-win"
    }]);
    win_obs["composite"] = json!({
        "status": "unsupported",
        "sources": [],
        "reason": "windows-collector-not-qualified"
    });
    assert_eq!(
        validate_host_identifier_payload(&win_obs).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );
    let mut linux_cross = host_ex.clone();
    linux_cross["sources"] = json!([{
        "source": "io-platform-uuid",
        "tier": "base",
        "status": "observed",
        "identifier_ref": "id-mac"
    }]);
    assert_eq!(
        validate_host_identifier_payload(&linux_cross).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );

    // (2) Custom process derivation_id refused (devrev GR-15)
    let mut custom_deriv = bad_proc_input.clone();
    custom_deriv.derivation_id = "urn:example:custom:v0".to_string();
    assert_eq!(
        derive_process_identifier(&custom_deriv).unwrap_err(),
        IdentifierRefusal::InvalidDerivationId
    );

    // (3) Host absence payload cannot smuggle an unbacked host-composite identifier (GR-01)
    let mut absent_host = host_ex.clone();
    absent_host["sources"] = json!([{
        "source": "machine-id",
        "tier": "base",
        "status": "inaccessible",
        "reason": "permission-denied"
    }]);
    absent_host["composite"] = json!({
        "status": "inaccessible",
        "sources": ["machine-id"],
        "reason": "base-tier-source-unavailable"
    });
    // Empty composite.sources or mismatched blocking status on Linux absence path refused (GR-20)
    let mut bad_absent_empty = absent_host.clone();
    bad_absent_empty["composite"]["sources"] = json!([]);
    assert_eq!(
        validate_host_identifier_payload(&bad_absent_empty).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );
    let mut bad_absent_status = absent_host.clone();
    bad_absent_status["composite"]["status"] = json!("not-present");
    assert_eq!(
        validate_host_identifier_payload(&bad_absent_status).unwrap_err(),
        IdentifierRefusal::InvalidPayload
    );

    // Weak container-id host recipe relabeled as device/device-bound refused (GR-19)
    let mut weak_relabeled = bad_proc_input.clone();
    weak_relabeled.host_scope.derivation = ProfileRef::new(
        HostSource::ContainerId.derivation_id(),
        HOST_IDENTIFIER_PROFILE_REVISION,
    );
    assert_eq!(
        derive_process_identifier(&weak_relabeled).unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );
    let absent_digest = canonical_sha256_value(&absent_host).unwrap();
    let smuggled_host_report = build_observation_only_report_envelope(
        "rep-absent-host",
        absent_host["observed_at"].as_str().unwrap(),
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![json!({"id": "host-1", "kind": absent_host["host_subject_kind"]})],
        vec![json!({
            "id": "id-smuggled-comp",
            "subject_ref": "host-1",
            "namespace": absent_host["namespace"],
            "value": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "derivation": {
                "id": "urn:3leaps:identity-evidence:host-composite:v0",
                "revision": HOST_IDENTIFIER_PROFILE_REVISION,
            },
            "stability": "installation",
            "clone_behavior": "copyable",
        })],
        vec![json!({
            "id": "ev-host",
            "subject_ref": "host-1",
            "method": "os-observation",
            "source": "linux-host-observer",
            "collector": "sysprims",
            "collected_at": absent_host["observed_at"],
            "format_profile": {
                "id": HOST_IDENTIFIER_PROFILE_ID,
                "revision": HOST_IDENTIFIER_PROFILE_REVISION,
            },
            "digest": absent_digest,
        })],
    );
    assert_eq!(
        validate_identifier_report_admission(
            &smuggled_host_report,
            &absent_host,
            HOST_IDENTIFIER_PROFILE_ID
        )
        .unwrap_err(),
        IdentifierRefusal::IdentifierBindingMismatch
    );

    // (4) Same-profile multi-evidence report admits both distinct payloads by digest (GR-15)
    let mut proc_ex_2 = proc_ex.clone();
    proc_ex_2["process"]["subject_ref"] = json!("subj-proc-2");
    proc_ex_2["process"]["pid"] = json!("4243");
    proc_ex_2["identifier_ref"] = json!("id-proc-2");
    let derived_proc_2 = validate_process_identifier_payload(&proc_ex_2)
        .unwrap()
        .unwrap();
    let d1 = canonical_sha256_value(&proc_ex).unwrap();
    let d2 = canonical_sha256_value(&proc_ex_2).unwrap();
    let multi_proc_report = build_observation_only_report_envelope(
        "rep-multi-proc",
        proc_ex["observed_at"].as_str().unwrap(),
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![
            json!({"id": "subj-proc-1", "kind": "process"}),
            json!({"id": "subj-proc-2", "kind": "process"}),
        ],
        vec![
            json!({
                "id": "id-proc-1",
                "subject_ref": "subj-proc-1",
                "namespace": proc_ex["namespace"],
                "value": derived_proc.value,
                "derivation": {
                    "id": PROCESS_IDENTIFIER_DERIVATION_ID,
                    "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
                },
                "stability": "process",
                "clone_behavior": "unknown",
            }),
            json!({
                "id": "id-proc-2",
                "subject_ref": "subj-proc-2",
                "namespace": proc_ex_2["namespace"],
                "value": derived_proc_2.value,
                "derivation": {
                    "id": PROCESS_IDENTIFIER_DERIVATION_ID,
                    "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
                },
                "stability": "process",
                "clone_behavior": "unknown",
            }),
        ],
        vec![
            json!({
                "id": "ev-proc-1",
                "subject_ref": "subj-proc-1",
                "identifier_ref": "id-proc-1",
                "method": "os-observation",
                "source": "linux-proc-observer",
                "collector": "sysprims",
                "collected_at": proc_ex["observed_at"],
                "format_profile": {
                    "id": PROCESS_IDENTIFIER_PROFILE_ID,
                    "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
                },
                "digest": d1,
            }),
            json!({
                "id": "ev-proc-2",
                "subject_ref": "subj-proc-2",
                "identifier_ref": "id-proc-2",
                "method": "os-observation",
                "source": "linux-proc-observer",
                "collector": "sysprims",
                "collected_at": proc_ex_2["observed_at"],
                "format_profile": {
                    "id": PROCESS_IDENTIFIER_PROFILE_ID,
                    "revision": PROCESS_IDENTIFIER_PROFILE_REVISION,
                },
                "digest": d2,
            }),
        ],
    );
    validate_identifier_report_admission(
        &multi_proc_report,
        &proc_ex,
        PROCESS_IDENTIFIER_PROFILE_ID,
    )
    .unwrap();
    validate_identifier_report_admission(
        &multi_proc_report,
        &proc_ex_2,
        PROCESS_IDENTIFIER_PROFILE_ID,
    )
    .unwrap();

    // (5) Host declaration bound to a process subject refused (devrev GR-16)
    let hd_props = validate_host_declaration_payload(&host_decl_ex).unwrap();
    let (hd_ident, _) =
        derive_host_declaration(host_decl_ex["namespace"].as_str().unwrap(), &hd_props).unwrap();
    let hd_digest = canonical_sha256_value(&host_decl_ex).unwrap();
    let wrong_subj_decl = build_observation_only_report_envelope(
        "rep-wrong-subj",
        host_decl_ex["declared_at"].as_str().unwrap(),
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_string(),
        },
        vec![json!({"id": "subj-1", "kind": "process"})],
        vec![json!({
            "id": host_decl_ex["identifier_ref"],
            "subject_ref": "subj-1",
            "namespace": hd_ident.namespace,
            "value": hd_ident.value,
            "derivation": {
                "id": hd_ident.derivation.id,
                "revision": hd_ident.derivation.revision,
            },
            "stability": "unknown",
            "clone_behavior": "copyable",
        })],
        vec![json!({
            "id": "ev-decl",
            "subject_ref": "subj-1",
            "identifier_ref": host_decl_ex["identifier_ref"],
            "method": "declaration",
            "source": "operator-input",
            "collector": "ops",
            "collected_at": host_decl_ex["declared_at"],
            "format_profile": {
                "id": HOST_DECLARATION_PROFILE_ID,
                "revision": HOST_DECLARATION_PROFILE_REVISION,
            },
            "digest": hd_digest,
        })],
    );
    assert_eq!(
        validate_identifier_report_admission(
            &wrong_subj_decl,
            &host_decl_ex,
            HOST_DECLARATION_PROFILE_ID
        )
        .unwrap_err(),
        IdentifierRefusal::IdentifierBindingMismatch
    );

    // Round 5 regressions:
    // (1) Genuine macOS derive_host_composite (device/unknown) -> to_host_scope -> derive_process_identifier succeeds
    let mut mac_srcs = BTreeMap::new();
    mac_srcs.insert(
        HostSource::IoPlatformUuid,
        "550e8400-e29b-41d4-a716-446655440000".to_string(),
    );
    let mac_comp = derive_host_composite("example.test/hosts", "macos", &mac_srcs).unwrap();
    let mac_scope = mac_comp.to_host_scope().unwrap();
    assert_eq!(mac_scope.stability, "device");
    assert_eq!(mac_scope.clone_behavior, "unknown");
    let mac_proc_ok = derive_process_identifier(&ProcessIdentifierInput {
        platform_family: "macos".to_string(),
        namespace: "example.test/procs".to_string(),
        derivation_id: PROCESS_IDENTIFIER_DERIVATION_ID.to_string(),
        host_scope: mac_scope.clone(),
        boot_id_status: "observed".to_string(),
        boot_id: Some("4b9c1a10-2d73-4f88-9b31-8f936a1b2c3d".to_string()),
        pid_numbering_namespace_status: "unsupported".to_string(),
        pid_numbering_namespace: None,
        pid: "4242".to_string(),
        observer_time_namespace_status: "unsupported".to_string(),
        observer_time_namespace_value: None,
        start_identity_status: "observed".to_string(),
        start_identity_profile: ProfileRef::new(
            "urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0",
            START_IDENTITY_PROFILE_REVISION,
        ),
        raw_start_ticks: Some("1732881600.123456".to_string()),
    });
    assert!(mac_proc_ok.is_ok());

    // (2) Promoted Linux composite (device/device-bound) and non-sha256 recognized host_scope.value refused
    let mut promoted_linux = bad_proc_input.clone();
    promoted_linux.host_scope.derivation = ProfileRef::new(
        "urn:3leaps:identity-evidence:host-composite:v0",
        HOST_IDENTIFIER_PROFILE_REVISION,
    );
    promoted_linux.host_scope.stability = "device".to_string();
    promoted_linux.host_scope.clone_behavior = "device-bound".to_string();
    assert_eq!(
        derive_process_identifier(&promoted_linux).unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );
    let mut non_sha_scope = bad_proc_input.clone();
    non_sha_scope.host_scope.derivation = ProfileRef::new(
        HostSource::MachineId.derivation_id(),
        HOST_IDENTIFIER_PROFILE_REVISION,
    );
    non_sha_scope.host_scope.stability = "installation".to_string();
    non_sha_scope.host_scope.clone_behavior = "copyable".to_string();
    non_sha_scope.host_scope.value = "550e8400-e29b-81d4-a716-446655440000".to_string();
    assert_eq!(
        derive_process_identifier(&non_sha_scope).unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );

    // (2b) Process-incarnation recipe cannot be promoted to host_scope (GR-22)
    let mut proc_as_host = bad_proc_input.clone();
    proc_as_host.host_scope.derivation = ProfileRef::new(
        PROCESS_IDENTIFIER_DERIVATION_ID,
        PROCESS_IDENTIFIER_PROFILE_REVISION,
    );
    proc_as_host.host_scope.stability = "device".to_string();
    proc_as_host.host_scope.clone_behavior = "device-bound".to_string();
    assert_eq!(
        derive_process_identifier(&proc_as_host).unwrap_err(),
        IdentifierRefusal::UnestablishedHostScope
    );

    // (3) Same-subject, same-namespace two-payload host bundle (each with source + composite) admits cleanly
    use sysprims_evidence::validate_identifier_report_bundle_admission;
    let p1 = json!({
        "profile": {"id": HOST_IDENTIFIER_PROFILE_ID, "revision": HOST_IDENTIFIER_PROFILE_REVISION},
        "observed_at": "2026-11-30T12:00:00Z",
        "namespace": "example.test/hosts",
        "platform_family": "linux",
        "host_subject_kind": "os-installation",
        "sources": [{"source": "machine-id", "tier": "base", "status": "observed", "identifier_ref": "id-src-1"}],
        "composite": {"status": "observed", "identifier_ref": "id-comp-1", "sources": ["machine-id"]},
        "continuity": {"boot_id": {"status": "observed", "value": "550e8400-e29b-41d4-a716-446655440000"}},
        "collector": {"name": "sysprims", "version": "0.5.2"}
    });
    let p2 = json!({
        "profile": {"id": HOST_IDENTIFIER_PROFILE_ID, "revision": HOST_IDENTIFIER_PROFILE_REVISION},
        "observed_at": "2026-11-30T12:01:00Z",
        "namespace": "example.test/hosts",
        "platform_family": "linux",
        "host_subject_kind": "os-installation",
        "sources": [{"source": "machine-id", "tier": "base", "status": "observed", "identifier_ref": "id-src-2"}],
        "composite": {"status": "observed", "identifier_ref": "id-comp-2", "sources": ["machine-id"]},
        "continuity": {"boot_id": {"status": "observed", "value": "550e8400-e29b-41d4-a716-446655440000"}},
        "collector": {"name": "sysprims", "version": "0.5.2"}
    });
    let hd1 = canonical_sha256_value(&p1).unwrap();
    let hd2 = canonical_sha256_value(&p2).unwrap();
    let sample_sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let bundle_report = build_observation_only_report_envelope(
        "rep-host-bundle",
        "2026-11-30T12:01:00Z",
        &ReportProducer {
            name: "sysprims".to_string(),
            revision: sample_sha.to_string(),
        },
        vec![json!({"id": "host-1", "kind": "os-installation"})],
        vec![
            json!({"id": "id-src-1", "subject_ref": "host-1", "namespace": "example.test/hosts", "value": sample_sha, "derivation": {"id": HostSource::MachineId.derivation_id(), "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "stability": "installation", "clone_behavior": "copyable"}),
            json!({"id": "id-comp-1", "subject_ref": "host-1", "namespace": "example.test/hosts", "value": sample_sha, "derivation": {"id": "urn:3leaps:identity-evidence:host-composite:v0", "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "stability": "installation", "clone_behavior": "copyable"}),
            json!({"id": "id-src-2", "subject_ref": "host-1", "namespace": "example.test/hosts", "value": sample_sha, "derivation": {"id": HostSource::MachineId.derivation_id(), "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "stability": "installation", "clone_behavior": "copyable"}),
            json!({"id": "id-comp-2", "subject_ref": "host-1", "namespace": "example.test/hosts", "value": sample_sha, "derivation": {"id": "urn:3leaps:identity-evidence:host-composite:v0", "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "stability": "installation", "clone_behavior": "copyable"}),
        ],
        vec![
            json!({"id": "ev-1", "subject_ref": "host-1", "identifier_ref": "id-comp-1", "method": "os-observation", "source": "linux-host-observer", "collector": "sysprims", "collected_at": "2026-11-30T12:00:00Z", "format_profile": {"id": HOST_IDENTIFIER_PROFILE_ID, "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "digest": hd1}),
            json!({"id": "ev-2", "subject_ref": "host-1", "identifier_ref": "id-comp-2", "method": "os-observation", "source": "linux-host-observer", "collector": "sysprims", "collected_at": "2026-11-30T12:01:00Z", "format_profile": {"id": HOST_IDENTIFIER_PROFILE_ID, "revision": HOST_IDENTIFIER_PROFILE_REVISION}, "digest": hd2}),
        ],
    );
    validate_identifier_report_bundle_admission(
        &bundle_report,
        &[
            (&p1, HOST_IDENTIFIER_PROFILE_ID),
            (&p2, HOST_IDENTIFIER_PROFILE_ID),
        ],
    )
    .unwrap();
    // Single-payload admission refuses unvalidated extra host identifiers (no unvalidated descriptor exemption)
    assert_eq!(
        validate_identifier_report_admission(&bundle_report, &p1, HOST_IDENTIFIER_PROFILE_ID)
            .unwrap_err(),
        IdentifierRefusal::IdentifierBindingMismatch
    );
}
