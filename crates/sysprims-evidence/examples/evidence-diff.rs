// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic NDJSON evaluation runner over the `identity-evidence/v0`
//! conformance corpus and `parity-cases.json` for cross-language parity checks
//! against `github.com/3leaps/sysprims/evidence`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use canonprims_core::Limits;
use serde_json::{json, Value};
use sysprims_evidence::{
    admit_and_validate_report, admit_identity_evidence_request,
    admit_identity_evidence_request_value, admit_live_observation, admit_report_bytes,
    bind_native_observation_report, build_identity_evidence_request,
    build_possession_proof_transcript, canonical_sha256_value, check_import_collisions,
    compare_host_identifiers, compare_native_observations_json, compute_public_key_digest,
    compute_request_digest, derive_arguments_digest, derive_executable_digest,
    derive_host_composite, derive_host_declaration, derive_host_source_token,
    derive_linux_namespace_context_digest, derive_linux_security_context_digest,
    derive_process_declaration, derive_process_identifier, json_equal,
    linux_id_is_unambiguously_mapped, necessary_conditions, process_session_fit,
    project_host_scope_urn, project_to_local_process_session_process_json, to_uuid_v8,
    validate_host_source_value, validate_namespace, validate_observation_shape,
    validate_provenance_dag, validate_report_shape, validate_session_bundle_shape,
    CryptoProfileStatus, FreshValue, HostComparePolicy, HostCompareSide, HostDeclarationProperties,
    HostScopeDescriptor, HostSource, IssuedFreshValue, Principal, ProcessDeclarationProperties,
    ProcessIdentifierInput, ProfileRef, ReplayClaimOutcome, RequestAdmissionContext,
    RequestBuildInput, RequestInputReport, RequestReplayStore, RequestTool, SessionKeyBindingMode,
    SignatureVerifier, SignatureVerifyResult, SourceFileKind, LOCAL_PROCESS_SESSION_PROFILE_ID,
    LOCAL_PROCESS_SESSION_PROFILE_REVISION, NATIVE_PROCESS_OBSERVATION_PROFILE_ID,
    NATIVE_PROCESS_OBSERVATION_PROFILE_REVISION, START_IDENTITY_PROFILE_REVISION,
};

fn emit_line(record: &Value) {
    let raw = serde_json::to_vec(record).expect("serialize NDJSON record");
    let canonical =
        canonprims_json::canonicalize(&raw, &Limits::default()).expect("canonicalize NDJSON");
    println!("{}", std::str::from_utf8(&canonical).unwrap());
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn materialize_wire_case(case: &Value) -> Vec<u8> {
    match case["kind"].as_str().expect("wire case kind") {
        "raw" => case["raw"].as_str().unwrap().as_bytes().to_vec(),
        "hex" => decode_hex(case["hex"].as_str().unwrap()),
        "padded-object" => {
            let total = case["bytes"].as_u64().unwrap() as usize;
            let mut out = Vec::with_capacity(total);
            out.push(b'{');
            out.resize(total - 1, b' ');
            out.push(b'}');
            out
        }
        "nested-array" => {
            let depth = case["depth"].as_u64().unwrap() as usize;
            let mut s = "[".repeat(depth);
            s.push('0');
            s.push_str(&"]".repeat(depth));
            s.into_bytes()
        }
        "number-array" => {
            let count = case["count"].as_u64().unwrap() as usize;
            let elems: Vec<&str> = std::iter::repeat_n("1e20", count).collect();
            format!("[{}]", elems.join(",")).into_bytes()
        }
        other => panic!("unknown wire case kind: {other}"),
    }
}

fn apply_json_changes(doc: &mut Value, changes: &[Value]) {
    for change in changes {
        let path = change["path"].as_array().expect("change path");
        let val = change["value"].clone();
        let mut cur = &mut *doc;
        for part in &path[..path.len() - 1] {
            if let Some(k) = part.as_str() {
                cur = cur.get_mut(k).expect("object key in change path");
            } else if let Some(idx) = part.as_u64() {
                cur = cur
                    .get_mut(idx as usize)
                    .expect("array index in change path");
            } else {
                panic!("unsupported path segment: {part:?}");
            }
        }
        let leaf = &path[path.len() - 1];
        if leaf.as_str() == Some("-") {
            cur.as_array_mut().expect("append target array").push(val);
        } else if let Some(k) = leaf.as_str() {
            cur.as_object_mut()
                .expect("leaf target object")
                .insert(k.to_string(), val);
        } else if let Some(idx) = leaf.as_u64() {
            cur.as_array_mut().expect("leaf target array")[idx as usize] = val;
        }
    }
}

fn parse_inputs_map(v: Option<&Value>) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    if let Some(obj) = v.and_then(Value::as_object) {
        for (k, val) in obj {
            map.insert(k.clone(), val.clone());
        }
    }
    map
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let corpus_dir = env::var("EVIDENCE_CORPUS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("tests/identity-evidence-v0"));
    let parity_path = env::var("EVIDENCE_PARITY_CASES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("tests/parity-cases.json"));

    let request_corpus_dir = env::var("EVIDENCE_REQUEST_CORPUS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("tests/identity-evidence-request-v0"));

    run_all(&corpus_dir, &parity_path);
    run_v0215_identifier_vectors(&corpus_dir);
    run_request_v0_vectors(&request_corpus_dir);
}

fn run_all(corpus_dir: &Path, parity_path: &Path) {
    let parity: Value =
        serde_json::from_slice(&fs::read(parity_path).expect("read parity-cases.json"))
            .expect("parse parity-cases.json");

    // 1. Wire admission cases
    let wire_doc: Value = serde_json::from_slice(
        &fs::read(corpus_dir.join("vectors/wire-admission.json")).expect("read wire vectors"),
    )
    .unwrap();
    for case in wire_doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(parity["extra_wire_cases"].as_array().unwrap().iter())
    {
        let id = case["id"].as_str().unwrap();
        let raw = materialize_wire_case(case);
        let expected = case["expected"].as_str().unwrap();
        match admit_report_bytes(&raw) {
            Ok(admitted) => {
                assert_eq!(expected, "accept", "wire case {id} expected refusal");
                let recomputed =
                    canonical_sha256_value(&admitted.value).expect("recompute value digest");
                assert_eq!(
                    recomputed, admitted.digest,
                    "wire value-digest roundtrip mismatch on {id}"
                );
                if let Some(exp_can) = case.get("canonical").and_then(Value::as_str) {
                    assert_eq!(
                        std::str::from_utf8(&admitted.canonical_bytes).unwrap(),
                        exp_can,
                        "wire canonical mismatch on {id}"
                    );
                }
                emit_line(&json!({
                    "suite": "wire",
                    "id": id,
                    "outcome": "accept",
                    "digest": admitted.digest,
                    "canonical_len": admitted.canonical_bytes.len(),
                }));
            }
            Err(err) => {
                assert_eq!(err.code(), expected, "wire refusal mismatch on {id}");
                emit_line(&json!({
                    "suite": "wire",
                    "id": id,
                    "outcome": err.code(),
                }));
            }
        }
    }

    // 2. Example reports
    let mut examples_by_stem: BTreeMap<String, Value> = BTreeMap::new();
    let mut report_inputs: BTreeMap<String, Value> = BTreeMap::new();
    let mut example_paths: Vec<PathBuf> = fs::read_dir(corpus_dir.join("examples"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    example_paths.sort();
    for p in &example_paths {
        let raw = fs::read(p).unwrap();
        let admitted = admit_report_bytes(&raw).expect("admit example report");
        let stem = p.file_stem().unwrap().to_str().unwrap().to_string();
        let rep_id = admitted.value["report_id"].as_str().unwrap().to_string();
        report_inputs.insert(rep_id, admitted.value.clone());
        examples_by_stem.insert(stem, admitted.value);
    }
    for p in &example_paths {
        let stem = p.file_stem().unwrap().to_str().unwrap();
        let raw = fs::read(p).unwrap();
        let admitted =
            admit_and_validate_report(&raw, Some(&report_inputs)).expect("validate example report");
        emit_line(&json!({
            "suite": "example-report",
            "id": stem,
            "outcome": "accept",
            "digest": admitted.digest,
        }));
    }

    // 3. Two-producer import collision
    let collision: Value = serde_json::from_slice(
        &fs::read(corpus_dir.join("fixtures/two-producer-collision.json")).unwrap(),
    )
    .unwrap();
    let col_inputs: Vec<Value> = collision["inputs"].as_array().unwrap().clone();
    let col_err = check_import_collisions(&col_inputs).expect_err("collision must refuse");
    assert_eq!(col_err.code(), collision["expected"].as_str().unwrap());
    emit_line(&json!({
        "suite": "import-collision",
        "id": "two-producer-collision",
        "outcome": col_err.code(),
    }));
    check_import_collisions(&[col_inputs[0].clone(), col_inputs[0].clone()])
        .expect("identical duplicate report import allowed");
    emit_line(&json!({
        "suite": "import-collision",
        "id": "identical-self-duplicate",
        "outcome": "accept",
    }));

    // 4. Report shape & semantic & provenance DAG cases
    for case in parity["report_shape_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let got = match validate_report_shape(&case["report"]) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "report shape case {id}");
        emit_line(&json!({ "suite": "report-shape", "id": id, "outcome": got }));
    }

    for case in parity["report_semantic_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        if case.get("skip_shape_assert").and_then(Value::as_bool) != Some(true) {
            validate_report_shape(&case["report"]).expect("semantic case must pass report shape");
        }
        let inputs = parse_inputs_map(case.get("inputs"));
        let got = match necessary_conditions(&case["report"], Some(&inputs)) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "report semantic case {id}");
        emit_line(&json!({ "suite": "report-semantic", "id": id, "outcome": got }));
    }

    for case in parity["provenance_dag_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let max_depth = case["max_depth"].as_u64().unwrap() as usize;
        let inputs = parse_inputs_map(case.get("inputs"));
        match validate_provenance_dag(&case["report"], &inputs, max_depth) {
            Ok(()) => {
                assert_eq!(expected, "accept", "dag case {id}");
                emit_line(&json!({
                    "suite": "provenance-dag",
                    "id": id,
                    "outcome": "accept",
                }));
            }
            Err(e) => {
                assert_eq!(e.code(), expected, "dag case {id}");
                emit_line(&json!({
                    "suite": "provenance-dag",
                    "id": id,
                    "outcome": e.code(),
                }));
            }
        }
    }

    // 5. Local-process-session fit cases
    let sess_dir = corpus_dir.join("profiles/local-process-session");
    let sess_bundle: Value =
        serde_json::from_slice(&fs::read(sess_dir.join("evidence.example.json")).unwrap()).unwrap();
    validate_session_bundle_shape(&sess_bundle).expect("valid session bundle example");
    let orig_ctx: Value = serde_json::from_slice(
        &fs::read(sess_dir.join("evaluation-context.example.json")).unwrap(),
    )
    .unwrap();
    let sess_prof = ProfileRef::new(
        LOCAL_PROCESS_SESSION_PROFILE_ID,
        LOCAL_PROCESS_SESSION_PROFILE_REVISION,
    );
    let sess_cases_a: Vec<Value> =
        serde_json::from_slice(&fs::read(sess_dir.join("cases.json")).unwrap()).unwrap();
    let sess_cases_b: Vec<Value> =
        serde_json::from_slice(&fs::read(sess_dir.join("report-cases.json")).unwrap()).unwrap();
    for case in sess_cases_a.iter().chain(sess_cases_b.iter()) {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let mut ctx = orig_ctx.clone();
        let mut rep = examples_by_stem["local-process-session-launch"].clone();
        let mut orig_rep = rep.clone();
        let mut ctx_changes: Vec<Value> = case
            .get("context_changes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if let Some(ch) = case.get("change") {
            if !ch.is_null() {
                ctx_changes.insert(0, ch.clone());
            }
        }
        apply_json_changes(&mut ctx, &ctx_changes);
        if let Some(rc) = case.get("report_changes").and_then(Value::as_array) {
            apply_json_changes(&mut rep, rc);
        }
        if let Some(irc) = case.get("input_report_changes").and_then(Value::as_array) {
            apply_json_changes(&mut orig_rep, irc);
        }
        validate_report_shape(&rep).unwrap();
        let mut in_map = BTreeMap::new();
        in_map.insert(
            orig_rep["report_id"].as_str().unwrap().to_string(),
            orig_rep,
        );
        necessary_conditions(&rep, Some(&in_map)).unwrap();
        let got = match process_session_fit(&rep, &sess_bundle, &ctx, &sess_prof) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "session fit case {id}");
        emit_line(&json!({ "suite": "session-fit", "id": id, "outcome": got }));
    }

    for case in parity["extra_session_fit_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        if case.get("skip_shape_assert").and_then(Value::as_bool) != Some(true) {
            validate_session_bundle_shape(&case["bundle"]).unwrap();
        }
        let got = match process_session_fit(
            &case["report"],
            &case["bundle"],
            &case["context"],
            &sess_prof,
        ) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "extra session fit case {id}");
        emit_line(&json!({ "suite": "session-fit-extra", "id": id, "outcome": got }));
    }

    // 6. Native-process-observation shape, admit, compare, project, bind & preimage suites
    let obs_prof = ProfileRef::new(
        NATIVE_PROCESS_OBSERVATION_PROFILE_ID,
        NATIVE_PROCESS_OBSERVATION_PROFILE_REVISION,
    );

    for case in parity["observation_shape_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let got = match validate_observation_shape(&case["obs"]) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "obs shape case {id}");
        emit_line(&json!({ "suite": "obs-shape", "id": id, "outcome": got }));
    }

    for case in parity["observation_admit_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let now_opt = case.get("now_utc").and_then(Value::as_str);
        let rep_opt = case.get("report").filter(|v| !v.is_null());
        let inputs = parse_inputs_map(case.get("inputs"));
        let got = match admit_live_observation(
            &case["obs"],
            now_opt,
            &obs_prof,
            rep_opt,
            Some(&inputs),
        ) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "obs admit case {id}");
        emit_line(&json!({ "suite": "obs-admit", "id": id, "outcome": got }));
    }

    for case in parity["observation_compare_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let got = compare_native_observations_json(
            &case["baseline"],
            &case["candidate"],
            &case["policy"],
            &obs_prof,
        )
        .as_code();
        assert_eq!(got, expected, "obs compare case {id}");
        emit_line(&json!({ "suite": "obs-compare", "id": id, "outcome": got }));
    }

    for case in parity["observation_projection_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let rep_opt = case.get("report").filter(|v| !v.is_null());
        let inputs = parse_inputs_map(case.get("inputs"));
        match project_to_local_process_session_process_json(
            &case["obs"],
            &case["host_scope_trusted"],
            &case["now_utc"],
            &obs_prof,
            rep_opt,
            Some(&inputs),
            case.get("allowed_clone_behaviors"),
        ) {
            Ok(proj) => {
                assert_eq!(expected, "accept", "obs projection case {id}");
                assert!(
                    json_equal(&proj, &case["projected"]),
                    "projected payload mismatch on {id}"
                );
                let digest = canonical_sha256_value(&proj).unwrap();
                emit_line(&json!({
                    "suite": "obs-projection",
                    "id": id,
                    "outcome": "accept",
                    "digest": digest,
                }));
            }
            Err(e) => {
                assert_eq!(e.code(), expected, "obs projection refusal on {id}");
                emit_line(&json!({
                    "suite": "obs-projection",
                    "id": id,
                    "outcome": e.code(),
                }));
            }
        }
    }

    for case in parity["observation_bind_cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        let got = match bind_native_observation_report(&case["report"], &case["obs"], &obs_prof) {
            Ok(()) => "accept".to_string(),
            Err(e) => e.code,
        };
        assert_eq!(got, expected, "obs bind case {id}");
        emit_line(&json!({ "suite": "obs-bind", "id": id, "outcome": got }));
    }

    // Golden preimage & overflow-mapping parity lines
    let linux_obs: Value = serde_json::from_slice(
        &fs::read(
            corpus_dir.join("profiles/native-process-observation/evidence.linux.example.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let argv_dig = derive_arguments_digest(&[&b"/usr/bin/sleep"[..], &b"300"[..]]);
    let exe_dig = derive_executable_digest(b"\x7fELF-synthetic-sleep-image-v0\n");
    let mut ns_map = BTreeMap::new();
    for (k, v) in [
        ("cgroup", "ns:0:4:4026531835"),
        ("ipc", "ns:0:4:4026531839"),
        ("mnt", "ns:0:4:4026531840"),
        ("net", "ns:0:4:4026531992"),
        ("pid", "ns:0:4:4026531836"),
        ("time", "ns:0:4:4026531834"),
        ("time_for_children", "ns:0:4:4026531834"),
        ("user", "ns:0:4:4026531837"),
        ("uts", "ns:0:4:4026531838"),
    ] {
        ns_map.insert(k.to_string(), v.to_string());
    }
    let ns_dig = derive_linux_namespace_context_digest(&ns_map).unwrap();
    let sec_dig = derive_linux_security_context_digest(
        b"observer_user_ns=userns:0:4:4026531837;groups=27,1000;no_new_privs=1;seccomp=2;cap_inh=0000000000000000;cap_prm=0000000000000000;cap_eff=0000000000000000;cap_bnd=000001ffffffffff;cap_amb=0000000000000000",
    )
    .unwrap();
    let hs_urn = project_host_scope_urn(&linux_obs["process"]["host_scope"]).unwrap();
    let id_checks = [
        linux_id_is_unambiguously_mapped(1000, &[(0, u32::MAX)], 65534),
        linux_id_is_unambiguously_mapped(65534, &[(0, u32::MAX)], 65534),
        linux_id_is_unambiguously_mapped(u32::MAX, &[(0, u32::MAX)], 65534),
        linux_id_is_unambiguously_mapped(1000, &[(0, 65536)], 65534),
        linux_id_is_unambiguously_mapped(65534, &[(0, 65536)], 65534),
        linux_id_is_unambiguously_mapped(70000, &[(0, 65536)], 65534),
    ];
    emit_line(&json!({
        "suite": "preimage-goldens",
        "id": "linux-goldens",
        "arguments_digest": argv_dig,
        "executable_digest": exe_dig,
        "namespace_context_digest": ns_dig,
        "security_context_digest": sec_dig,
        "host_scope_urn": hs_urn,
        "id_map_checks": id_checks,
    }));

    if let Ok(extra_path) = env::var("EVIDENCE_EXTRA_OBSERVATION_CASES") {
        if !extra_path.is_empty() {
            run_extra_observation_pack(Path::new(&extra_path), &obs_prof);
        }
    }
    if let Ok(extra_deriv_path) = env::var("EVIDENCE_EXTRA_DERIVATION_CASES") {
        if !extra_deriv_path.is_empty() {
            run_extra_derivation_pack(Path::new(&extra_deriv_path));
        }
    }
}

fn run_extra_observation_pack(path: &Path, obs_prof: &ProfileRef) {
    let doc: Value = serde_json::from_slice(&fs::read(path).expect("read extra observation cases"))
        .expect("parse extra observation cases");
    let cases = if let Some(arr) = doc.as_array() {
        arr.clone()
    } else if let Some(arr) = doc.get("cases").and_then(Value::as_array) {
        arr.clone()
    } else {
        Vec::new()
    };
    for case in &cases {
        let id = case["id"].as_str().unwrap_or("unnamed");
        let kind = case
            .get("kind")
            .or_else(|| case.get("operation"))
            .and_then(Value::as_str)
            .unwrap_or("compare");
        match kind {
            "compare" => {
                let expected = case["expected"].as_str().unwrap();
                let got = compare_native_observations_json(
                    &case["baseline"],
                    &case["candidate"],
                    &case["policy"],
                    obs_prof,
                )
                .as_code();
                assert_eq!(got, expected, "extra compare case {id}");
                emit_line(&json!({ "suite": "extra-obs", "id": id, "outcome": got }));
            }
            "admit" => {
                let expected = case["expected"].as_str().unwrap();
                let now_opt = case
                    .get("now_utc")
                    .or_else(|| case.get("now"))
                    .and_then(Value::as_str);
                let rep_opt = case.get("report").filter(|v| !v.is_null());
                let inputs =
                    parse_inputs_map(case.get("inputs").or_else(|| case.get("input_reports")));
                match admit_live_observation(
                    &case["obs"],
                    now_opt,
                    obs_prof,
                    rep_opt,
                    Some(&inputs),
                ) {
                    Ok(()) => {
                        assert_eq!("accept", expected, "extra admit case {id}");
                        emit_line(&json!({ "suite": "extra-obs", "id": id, "outcome": "accept" }));
                    }
                    Err(e) => {
                        assert!(!e.code().is_empty(), "empty refusal code on {id}");
                        if expected != "refusal" && expected != "refuse" {
                            assert_eq!(e.code(), expected, "extra admit case {id}");
                        }
                        emit_line(&json!({ "suite": "extra-obs", "id": id, "outcome": e.code() }));
                    }
                }
            }
            "project" | "projection" => {
                let expected = case["expected"].as_str().unwrap();
                let now_val = case
                    .get("now_utc")
                    .or_else(|| case.get("now"))
                    .unwrap_or(&Value::Null);
                let rep_opt = case.get("report").filter(|v| !v.is_null());
                let inputs =
                    parse_inputs_map(case.get("inputs").or_else(|| case.get("input_reports")));
                match project_to_local_process_session_process_json(
                    &case["obs"],
                    case.get("host_scope_trusted").unwrap_or(&Value::Null),
                    now_val,
                    obs_prof,
                    rep_opt,
                    Some(&inputs),
                    case.get("allowed_clone_behaviors"),
                ) {
                    Ok(proj) => {
                        assert_eq!(expected, "accept", "extra projection case {id}");
                        if let Some(exp_proj) = case.get("projected") {
                            assert!(json_equal(&proj, exp_proj), "extra projected mismatch {id}");
                        }
                        let digest = canonical_sha256_value(&proj).unwrap();
                        emit_line(&json!({
                            "suite": "extra-obs",
                            "id": id,
                            "outcome": "accept",
                            "digest": digest,
                        }));
                    }
                    Err(e) => {
                        assert!(!e.code().is_empty(), "empty refusal code on {id}");
                        if expected != "refusal" && expected != "refuse" {
                            assert_eq!(e.code(), expected, "extra projection refusal {id}");
                        }
                        emit_line(&json!({
                            "suite": "extra-obs",
                            "id": id,
                            "outcome": e.code(),
                        }));
                    }
                }
            }
            "shape" => {
                let expected = case["expected"].as_str().unwrap();
                match validate_observation_shape(&case["obs"]) {
                    Ok(()) => {
                        assert_eq!("accept", expected, "extra shape case {id}");
                        emit_line(&json!({ "suite": "extra-obs", "id": id, "outcome": "accept" }));
                    }
                    Err(e) => {
                        assert!(!e.code().is_empty(), "empty refusal code on {id}");
                        if expected != "refusal" && expected != "refuse" {
                            assert_eq!(e.code(), expected, "extra shape case {id}");
                        }
                        emit_line(&json!({ "suite": "extra-obs", "id": id, "outcome": e.code() }));
                    }
                }
            }
            other => panic!("unsupported extra case kind {other} on {id}"),
        }
    }
}

fn run_extra_derivation_pack(path: &Path) {
    let doc: Value = serde_json::from_slice(&fs::read(path).expect("read extra derivation cases"))
        .expect("parse extra derivation cases");
    let vectors = if let Some(arr) = doc.as_array() {
        arr.clone()
    } else if let Some(arr) = doc.get("derivation_vectors").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(arr) = doc.get("cases").and_then(Value::as_array) {
        arr.clone()
    } else {
        Vec::new()
    };
    for vec_case in &vectors {
        let id = vec_case["id"].as_str().unwrap_or("unnamed");
        let kind = vec_case["kind"].as_str().expect("derivation vector kind");
        let deriv = vec_case["derivation"]
            .as_str()
            .expect("derivation vector derivation");
        let input = &vec_case["input"];
        let res: Result<String, String> = match deriv {
            "arguments_digest" => {
                let argv: Vec<Vec<u8>> = input["argv_hex"]
                    .as_array()
                    .expect("argv_hex array")
                    .iter()
                    .map(|v| decode_hex(v.as_str().expect("argv_hex item")))
                    .collect();
                Ok(derive_arguments_digest(&argv))
            }
            "executable_digest" => {
                let img = decode_hex(input["image_hex"].as_str().expect("image_hex"));
                Ok(derive_executable_digest(&img))
            }
            "namespace_context_digest" => {
                let mut ns_map = BTreeMap::new();
                let mut dup = false;
                if let Some(obj) = input["entries"].as_object() {
                    for (k, v) in obj {
                        ns_map.insert(k.clone(), v.as_str().expect("ns entry string").to_string());
                    }
                } else if let Some(arr) = input["entries"].as_array() {
                    for pair in arr {
                        let p = pair.as_array().expect("ns entry [k, v] pair");
                        assert_eq!(p.len(), 2, "ns entry pair len on {id}");
                        let k = p[0].as_str().expect("ns entry key").to_string();
                        let v = p[1].as_str().expect("ns entry value").to_string();
                        if ns_map.insert(k, v).is_some() {
                            dup = true;
                        }
                    }
                } else {
                    panic!("unsupported entries shape on {id}");
                }
                if dup {
                    Err("duplicate-linux-ns-entry".to_string())
                } else {
                    derive_linux_namespace_context_digest(&ns_map).map_err(|e| e.code)
                }
            }
            "security_context_digest" => {
                let raw = input["canonical_context_ascii"]
                    .as_str()
                    .expect("canonical_context_ascii");
                derive_linux_security_context_digest(raw.as_bytes()).map_err(|e| e.code)
            }
            "host_scope_urn" => {
                let hs = if input.get("derivation").is_some() {
                    input.clone()
                } else {
                    json!({
                        "namespace": input["namespace"],
                        "value": input["value"],
                        "derivation": {
                            "id": input["derivation_id"],
                            "revision": input["derivation_revision"],
                        },
                        "stability": input["stability"],
                        "clone_behavior": input["clone_behavior"],
                    })
                };
                project_host_scope_urn(&hs).map_err(|e| e.code)
            }
            other => panic!("unsupported derivation kind {other} on {id}"),
        };
        match kind {
            "derive" => {
                let expected = vec_case["expected"].as_str().expect("expected digest/urn");
                let got = res.unwrap_or_else(|e| panic!("unexpected refusal {e} on {id}"));
                assert_eq!(got, expected, "extra derive mismatch {id}");
                emit_line(&json!({ "suite": "extra-derive", "id": id, "outcome": got }));
            }
            "derive-refuse" => {
                let expected = vec_case
                    .get("expected")
                    .and_then(Value::as_str)
                    .unwrap_or("refuse");
                let code = res.expect_err(&format!("expected refusal on {id}"));
                assert!(!code.is_empty(), "empty refusal code on {id}");
                if expected != "refuse" && expected != "refusal" {
                    assert_eq!(code, expected, "extra derive-refuse mismatch {id}");
                }
                emit_line(&json!({ "suite": "extra-derive", "id": id, "outcome": code }));
            }
            other => panic!("unsupported derivation vector kind {other} on {id}"),
        }
    }
}

fn run_v0215_identifier_vectors(corpus_dir: &Path) {
    // 10. Crucible v0.2.15 host/process identifiers, UUIDv8, declarations, and comparator
    let profiles_dir = corpus_dir.join("profiles");
    let host_vecs: Value = serde_json::from_slice(
        &fs::read(profiles_dir.join("host-identifier/vectors.json")).unwrap(),
    )
    .unwrap();
    for v in host_vecs["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let got = derive_host_source_token(
            v["namespace"].as_str().unwrap(),
            v["derivation_id"].as_str().unwrap(),
            v["source"].as_str().unwrap(),
            v["canonical_value"].as_str().unwrap(),
        )
        .unwrap();
        emit_line(&json!({ "suite": "host-id-derive", "id": id, "outcome": got }));
    }
    for v in host_vecs["composite_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let mut obs = BTreeMap::new();
        for (k, val) in v["observed_sources"].as_object().unwrap() {
            obs.insert(
                HostSource::from_slug(k).unwrap(),
                val.as_str().unwrap().to_string(),
            );
        }
        let out = match derive_host_composite(
            v["namespace"].as_str().unwrap(),
            v["platform_family"].as_str().unwrap(),
            &obs,
        ) {
            Ok(ident) => format!(
                "{}|{}|{}",
                ident.value, ident.stability, ident.clone_behavior
            ),
            Err(e) => e.as_str().to_string(),
        };
        emit_line(&json!({ "suite": "host-id-composite", "id": id, "outcome": out }));
    }
    for v in host_vecs["uuid_v8_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let got = to_uuid_v8(v["sha256_value"].as_str().unwrap()).unwrap();
        emit_line(&json!({ "suite": "host-id-uuidv8", "id": id, "outcome": got }));
    }
    for v in host_vecs["source_validation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let src = HostSource::from_slug(v["source"].as_str().unwrap()).unwrap();
        let fk = SourceFileKind::from_slug(v["file_kind"].as_str().unwrap());
        let out = match validate_host_source_value(src, v["raw"].as_str().unwrap(), fk) {
            Ok(c) => format!("ok:{c}"),
            Err(e) => format!("err:{}", e.as_str()),
        };
        emit_line(&json!({ "suite": "host-id-source", "id": id, "outcome": out }));
    }
    for v in host_vecs["namespace_validation_vectors"]
        .as_array()
        .unwrap()
    {
        let id = v["id"].as_str().unwrap();
        let out = match validate_namespace(v["namespace"].as_str().unwrap()) {
            Ok(()) => "ok".to_string(),
            Err(e) => e.as_str().to_string(),
        };
        emit_line(&json!({ "suite": "host-id-namespace", "id": id, "outcome": out }));
    }

    let host_cmp: Value = serde_json::from_slice(
        &fs::read(profiles_dir.join("host-identifier/comparison-cases.json")).unwrap(),
    )
    .unwrap();
    for c in host_cmp["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let b: HostCompareSide = serde_json::from_value(c["baseline"].clone()).unwrap();
        let cand: HostCompareSide = serde_json::from_value(c["candidate"].clone()).unwrap();
        let pol: HostComparePolicy = serde_json::from_value(c["policy"].clone()).unwrap();
        let v = compare_host_identifiers(&b, &cand, &pol);
        emit_line(&json!({ "suite": "host-compare", "id": id, "outcome": v.qualified_slug() }));
    }

    let host_decl: Value = serde_json::from_slice(
        &fs::read(profiles_dir.join("host-declaration/vectors.json")).unwrap(),
    )
    .unwrap();
    for v in host_decl["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let props: HostDeclarationProperties =
            serde_json::from_value(v["declared_properties"].clone()).unwrap();
        let out = match derive_host_declaration(v["namespace"].as_str().unwrap(), &props) {
            Ok((ident, _)) => ident.value,
            Err(e) => e.as_str().to_string(),
        };
        emit_line(&json!({ "suite": "host-declaration", "id": id, "outcome": out }));
    }

    let proc_id: Value = serde_json::from_slice(
        &fs::read(profiles_dir.join("process-identifier/vectors.json")).unwrap(),
    )
    .unwrap();
    for v in proc_id["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let pf = v["platform_family"].as_str().unwrap();
        let host_scope: HostScopeDescriptor =
            serde_json::from_value(v["host_scope"].clone()).unwrap();
        let (pid_ns_status, pid_ns_val) = if pf == "macos" || pf == "windows" {
            ("unsupported".to_string(), None)
        } else {
            (
                "observed".to_string(),
                Some(v["pid_numbering_namespace"].as_str().unwrap().to_string()),
            )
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
        let out = match derive_process_identifier(&input) {
            Ok(ident) => format!("{}|{}", ident.value, ident.projected_start_identity),
            Err(e) => e.as_str().to_string(),
        };
        emit_line(&json!({ "suite": "process-identifier", "id": id, "outcome": out }));
    }

    let proc_decl: Value = serde_json::from_slice(
        &fs::read(profiles_dir.join("process-declaration/vectors.json")).unwrap(),
    )
    .unwrap();
    for v in proc_decl["derivation_vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let props: ProcessDeclarationProperties =
            serde_json::from_value(v["declared_properties"].clone()).unwrap();
        let out = match derive_process_declaration(v["namespace"].as_str().unwrap(), &props) {
            Ok((ident, _)) => ident.value,
            Err(e) => e.as_str().to_string(),
        };
        emit_line(&json!({ "suite": "process-declaration", "id": id, "outcome": out }));
    }
}

struct FixedRequestVerifier(SignatureVerifyResult);

impl SignatureVerifier for FixedRequestVerifier {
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

struct FixedRequestReplayStore(ReplayClaimOutcome);

impl RequestReplayStore for FixedRequestReplayStore {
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

fn run_request_v0_vectors(req_corpus_dir: &Path) {
    let vectors: Value =
        serde_json::from_slice(&fs::read(req_corpus_dir.join("vectors.json")).unwrap()).unwrap();

    // Derivations
    let pk_vec = &vectors["derivation_vectors"]["public_key_digest"];
    let pk_bytes = decode_hex_opt(pk_vec["canonical_pubkey_hex"].as_str()).unwrap();
    let pk_dig = compute_public_key_digest(
        pk_vec["representation_profile_id"].as_str().unwrap(),
        &pk_bytes,
    )
    .unwrap();
    emit_line(&json!({
        "suite": "request-derive",
        "id": "public_key_digest",
        "outcome": pk_dig,
    }));

    let tr_vec = &vectors["derivation_vectors"]["present_request_transcript"];
    let present_req: Value = serde_json::from_slice(
        &fs::read(req_corpus_dir.join(tr_vec["request_example"].as_str().unwrap())).unwrap(),
    )
    .unwrap();
    let req_dig = compute_request_digest(&present_req).unwrap();
    let transcript = build_possession_proof_transcript(&present_req).unwrap();
    emit_line(&json!({
        "suite": "request-derive",
        "id": "present_request_transcript",
        "request_digest": req_dig,
        "transcript_digest": transcript.digest,
    }));

    let parse_principal = |v: &Value| {
        Principal::new(
            v["namespace"].as_str().unwrap(),
            v["value"].as_str().unwrap(),
        )
    };
    let parse_profile_ref =
        |v: &Value| ProfileRef::new(v["id"].as_str().unwrap(), v["revision"].as_str().unwrap());

    for vec_case in vectors["admission_vectors"].as_array().unwrap() {
        let id = vec_case["id"].as_str().unwrap();
        let expected = vec_case["expected"].as_str().unwrap();
        let req = &vec_case["request"];
        let c = &vec_case["context"];

        let crypto_status = if vec_case["use_synthetic_selected_profile"].as_bool() == Some(true) {
            CryptoProfileStatus::Selected
        } else {
            CryptoProfileStatus::NotSelected
        };

        let v_ok = FixedRequestVerifier(SignatureVerifyResult::Valid);
        let v_inv = FixedRequestVerifier(SignatureVerifyResult::Invalid);
        let v_err = FixedRequestVerifier(SignatureVerifyResult::Unavailable);
        let verifier: Option<&dyn SignatureVerifier> =
            match c.get("verifier_state").and_then(Value::as_str) {
                Some("ok") => Some(&v_ok),
                Some("invalid") => Some(&v_inv),
                Some("error") => Some(&v_err),
                _ => None,
            };

        let r_ok = FixedRequestReplayStore(ReplayClaimOutcome::Claimed);
        let r_fv = FixedRequestReplayStore(ReplayClaimOutcome::FreshValueReplayed);
        let r_req = FixedRequestReplayStore(ReplayClaimOutcome::RequestIdReplayed);
        let r_unavail = FixedRequestReplayStore(ReplayClaimOutcome::Unavailable);
        let replay_store: Option<&dyn RequestReplayStore> =
            match c.get("replay_status").and_then(Value::as_str) {
                Some("claimed") => Some(&r_ok),
                Some("duplicate_fresh_value") => Some(&r_fv),
                Some("duplicate_request_id") => Some(&r_req),
                Some("unavailable") | Some("uncertain") => Some(&r_unavail),
                _ => None,
            };

        let mut profile_methods = BTreeMap::new();
        if let Some(obj) = c.get("profile_methods").and_then(Value::as_object) {
            for (k, val) in obj {
                if let Some((pid, prev)) = k.split_once('@') {
                    if let Some(m) = val.as_str() {
                        profile_methods.insert(ProfileRef::new(pid, prev), m.to_string());
                    }
                }
            }
        }
        let mut issued_fresh_values = Vec::new();
        if let Some(arr) = c.get("issued_fresh_values").and_then(Value::as_array) {
            for entry in arr {
                let fv = &entry["fresh_value"];
                issued_fresh_values.push(IssuedFreshValue {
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
        let mut input_reports = BTreeMap::new();
        if let Some(obj) = c.get("input_reports").and_then(Value::as_object) {
            for (k, v) in obj {
                input_reports.insert(k.clone(), RequestInputReport::Value(v.clone()));
            }
        }

        let ctx = RequestAdmissionContext {
            expected_audience: parse_principal(&c["expected_audience"]),
            expected_issuer: parse_principal(&c["expected_issuer"]),
            issued_fresh_values,
            now_utc: c["now"].as_str().unwrap().to_string(),
            commit_now_utc: None,
            profile_methods,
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

        match admit_identity_evidence_request_value(req, &ctx) {
            Ok(admitted) => {
                assert_eq!(expected, "admit", "request vector {id}");
                emit_line(&json!({
                    "suite": "request-admit",
                    "id": id,
                    "outcome": "admit",
                    "envelope_digest": admitted.envelope_digest,
                    "request_digest": admitted.request_digest,
                }));
            }
            Err(e) => {
                assert_eq!(e.code(), expected, "request vector {id}");
                emit_line(&json!({
                    "suite": "request-admit",
                    "id": id,
                    "outcome": e.code(),
                }));
            }
        }
    }

    // Shared positive case: large ordinary labels containing <, >, & within
    // both 256 KiB inner and 320 KiB outer canonical caps.
    let ex_path = req_corpus_dir.join("examples/observed-host-deferred-key.json");
    let ex_val: Value = serde_json::from_slice(&fs::read(&ex_path).unwrap()).unwrap();
    let html_label = "collector<a&b>".repeat(36);
    let mut big_report = ex_val["evidence"]["report"].clone();
    let base_ev = big_report["evidence"][0].clone();
    let mut big_items = Vec::with_capacity(166);
    for i in 0..166 {
        let mut item = base_ev.clone();
        item["id"] = Value::String(format!("ev-host-{i:04}"));
        item["source"] = Value::String(html_label.clone());
        item["collector"] = Value::String(html_label.clone());
        big_items.push(item);
    }
    big_report["evidence"] = Value::Array(big_items);
    let big_fv = FreshValue {
        value: ex_val["fresh_value"]["value"].as_str().unwrap().to_string(),
        issuer: parse_principal(&ex_val["fresh_value"]["issuer"]),
        issued_at: ex_val["fresh_value"]["issued_at"]
            .as_str()
            .unwrap()
            .to_string(),
        expires_at: ex_val["fresh_value"]["expires_at"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    let big_aud = parse_principal(&ex_val["audience"]);
    let big_built = build_identity_evidence_request(&RequestBuildInput {
        request_id: ex_val["request_id"].as_str().unwrap().to_string(),
        created_at: ex_val["created_at"].as_str().unwrap().to_string(),
        audience: big_aud.clone(),
        fresh_value: big_fv.clone(),
        report: big_report,
        tool: RequestTool {
            name: ex_val["tool"]["name"].as_str().unwrap().to_string(),
            version: ex_val["tool"]["version"].as_str().unwrap().to_string(),
        },
        session_key_mode: SessionKeyBindingMode::Deferred,
        session_key: None,
        proof: None,
    })
    .expect("build large HTML-char request");
    let mut big_methods = BTreeMap::new();
    big_methods.insert(
        ProfileRef::new(
            "urn:3leaps:identity-evidence:host-identifier:v0",
            "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
        ),
        "os-observation".to_string(),
    );
    let big_store = FixedRequestReplayStore(ReplayClaimOutcome::Claimed);
    let big_ctx = RequestAdmissionContext {
        expected_audience: big_aud.clone(),
        expected_issuer: big_fv.issuer.clone(),
        issued_fresh_values: vec![IssuedFreshValue {
            fresh_value: big_fv.clone(),
            audience: big_aud.clone(),
        }],
        now_utc: "2026-11-30T12:00:15Z".to_string(),
        commit_now_utc: None,
        profile_methods: big_methods,
        input_reports: BTreeMap::new(),
        crypto_profile_status: CryptoProfileStatus::NotSelected,
        accepted_suites: Vec::new(),
        accepted_key_representations: Vec::new(),
        verifier: None,
        supplied_public_key: None,
        supplied_signature: None,
        replay_store: Some(&big_store),
        max_fresh_value_seconds: None,
        max_future_skew_seconds: None,
    };
    let big_by_bytes = admit_identity_evidence_request(&big_built.canonical_bytes, &big_ctx)
        .expect("admit large HTML-char request bytes");
    let big_by_val = admit_identity_evidence_request_value(&big_built.value, &big_ctx)
        .expect("admit large HTML-char request value");
    emit_line(&json!({
        "suite": "request-large-html",
        "id": "build-and-admit",
        "outcome": "admit",
        "canonical_len": big_built.canonical_bytes.len(),
        "envelope_digest_bytes": big_by_bytes.envelope_digest,
        "request_digest_bytes": big_by_bytes.request_digest,
        "envelope_digest_value": big_by_val.envelope_digest,
        "request_digest_value": big_by_val.request_digest,
    }));
}
