//! Runs the crucible `process-catalog/v0` conformance vectors (vendored under
//! `testdata/conformance/catalog/process-catalog-v0/vectors`) against the
//! catalog API. The expected answers are authored in crucible, independent of
//! the generator that produced the tables.

use std::collections::BTreeSet;
use std::path::PathBuf;

use serde_json::{json, Map, Value};
use sysprims_catalog::*;

fn export_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/conformance/catalog/process-catalog-v0")
}

fn load(rel: &str) -> Value {
    let path = export_dir().join(rel);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing string {key} in {v}"))
}

fn i(v: &Value, key: &str) -> i32 {
    v[key]
        .as_i64()
        .unwrap_or_else(|| panic!("missing integer {key} in {v}")) as i32
}

fn err(e: CatalogError) -> Value {
    json!({"ok": false, "error": e.code()})
}

fn mapped(m: Option<&MappedCode>, code_key: &str, name_key: &str) -> Value {
    match m {
        None => json!({"disposition": "unmapped"}),
        Some(m) => {
            let mut o = Map::new();
            o.insert("disposition".into(), json!("mapped"));
            o.insert(code_key.into(), json!(m.code));
            o.insert(name_key.into(), json!(m.name));
            o.insert("quality".into(), json!(m.quality.as_str()));
            o.insert("invertible".into(), json!(m.invertible));
            Value::Object(o)
        }
    }
}

fn run(op: &str, input: &Value) -> Value {
    match op {
        "resolve_signal_name" => match resolve_signal_name(s(input, "query")) {
            Ok(sig) => json!({
                "ok": true,
                "id": sig.id,
                "name": sig.name,
                "sendable": sig.capabilities.sendable,
                "catchable": sig.capabilities.catchable,
            }),
            Err(e) => err(e),
        },
        "resolve_signal_number" => {
            let platform = match Platform::parse(s(input, "platform")) {
                Ok(p) => p,
                Err(e) => return err(e),
            };
            match resolve_signal_number(platform, i(input, "number")) {
                Ok(sig) => json!({"ok": true, "id": sig.id, "name": sig.name}),
                Err(e) => err(e),
            }
        }
        "match_signal_names" => {
            json!({"ok": true, "matches": match_signal_names(s(input, "pattern"))})
        }
        "resolve_windows_mapping" => {
            let sig = signal_by_id(s(input, "signal_id")).expect("vector names a known signal");
            // WindowsSupport has no native variant: a Windows mapping is never
            // native support.
            let is_native = false;
            let support = sig.platform_support.windows.as_str();
            match sig.windows_mapping {
                Some(WindowsMapping::ConsoleEvent {
                    convention,
                    event,
                    event_code,
                }) => json!({
                    "windows_support": support, "is_native": is_native,
                    "kind": "console_event", "convention": convention,
                    "event": event, "event_code": event_code,
                }),
                // The vector shape has no api field: a TerminateProcess mapping
                // reports null convention, event, and event_code.
                Some(WindowsMapping::TerminateProcess { .. }) => json!({
                    "windows_support": support, "is_native": is_native,
                    "kind": "terminate_process",
                    "convention": null, "event": null, "event_code": null,
                }),
                None => json!({
                    "windows_support": support, "is_native": is_native,
                    "kind": null, "convention": null, "event": null, "event_code": null,
                }),
            }
        }
        "resolve_exit_code" => {
            let row = if let Some(q) = input.get("query") {
                exit_code_by_name(q.as_str().unwrap())
            } else {
                exit_code(i(input, "code"))
            };
            match row {
                Ok(e) => {
                    let mut o = Map::new();
                    o.insert("ok".into(), json!(true));
                    o.insert("code".into(), json!(e.code));
                    o.insert("name".into(), json!(e.name));
                    o.insert("category".into(), json!(e.category));
                    if let Some(sid) = e.signal_id {
                        o.insert("signal_id".into(), json!(sid));
                    }
                    Value::Object(o)
                }
                Err(e) => err(e),
            }
        }
        "map_bsd_to_fulmen" => mapped(
            map_bsd_to_fulmen(i(input, "bsd_code")),
            "fulmen_code",
            "fulmen_name",
        ),
        "map_fulmen_to_bsd" => mapped(
            map_fulmen_to_bsd(i(input, "fulmen_code")),
            "bsd_code",
            "bsd_name",
        ),
        "compare_profile_code" => {
            let left = ExitProfile::parse(s(input, "left_profile")).expect("known profile");
            let right = ExitProfile::parse(s(input, "right_profile")).expect("known profile");
            let c = compare_profile_code(i(input, "code"), left, right);
            json!({"equivalent": c.equivalent, "left_name": c.left_name, "right_name": c.right_name})
        }
        "project_shell_signal_exit" => {
            let sid = s(input, "signal_id");
            let mut codes = Map::new();
            for p in input["platforms"].as_array().unwrap() {
                let platform = Platform::parse(p.as_str().unwrap()).unwrap();
                let code = shell_signal_exit_code(sid, platform).unwrap();
                codes.insert(platform.as_str().into(), json!(code));
            }
            let sp = shell_presentation();
            json!({"lossy": sp.lossy, "semantics": sp.semantics, "codes": codes})
        }
        "interpret_observed_exit_code" => {
            let platform = Platform::parse(s(input, "platform")).unwrap();
            let observed = match s(input, "observed_kind") {
                "exited" => ObservedTermination::Exited(i(input, "exit_code")),
                "signaled" => ObservedTermination::Signaled(i(input, "signal_number")),
                other => panic!("unknown observed_kind {other}"),
            };
            let r = interpret_observed_exit(observed, platform);
            json!({
                "proves_signal_termination": r.proves_signal_termination,
                "candidate_shell_presentation_signal":
                    r.candidate_shell_presentation_signal.map(|s| s.id),
                "semantics": shell_presentation().semantics,
            })
        }
        other => panic!("unhandled vector operation {other}"),
    }
}

#[test]
fn crucible_vectors_pass() {
    let mut ops = BTreeSet::new();
    let mut count = 0;
    for suite in [
        "vectors/signal-resolution.vectors.json",
        "vectors/exit-code-profiles.vectors.json",
    ] {
        let doc = load(suite);
        assert_eq!(doc["contract_id"], "contract:process-catalog/v0");
        for v in doc["vectors"].as_array().unwrap() {
            let id = s(v, "id");
            let op = s(v, "operation");
            ops.insert(op.to_string());
            let got = run(op, &v["input"]);
            assert_eq!(got, v["expected"], "vector {id} ({op})");
            count += 1;
        }
    }
    assert_eq!(count, 36, "vector count changed; review the new vectors");
    // Every operation the vector-suite schema declares is exercised.
    let schema = load("vector-suite.schema.json");
    let declared: BTreeSet<String> = schema["properties"]["vectors"]["items"]["properties"]
        ["operation"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(ops, declared, "operations exercised vs declared");
}
