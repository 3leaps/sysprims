//! Field-by-field parity between the generated tables and the vendored
//! export JSON. Independent of the generator: if codegen drops, reorders or
//! alters a field, this fails.

use std::path::PathBuf;

use serde_json::{json, Value};
use sysprims_catalog::*;

fn load(rel: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/conformance/catalog/process-catalog-v0")
        .join(rel);
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn unix_support(s: UnixSupport) -> &'static str {
    match s {
        UnixSupport::Native => "native",
        UnixSupport::Unsupported => "unsupported",
    }
}

fn triple(t: UnixTriple<i32>) -> Value {
    json!({"linux": t.linux, "darwin": t.darwin, "freebsd": t.freebsd})
}

fn signal_json(s: &Signal) -> Value {
    let mut v = json!({
        "id": s.id,
        "name": s.name,
        "aliases": s.aliases,
        "description": s.description,
        "capabilities": {"sendable": s.capabilities.sendable, "catchable": s.capabilities.catchable},
        "platform_numbers": triple(s.platform_numbers),
        "platform_support": {
            "linux": unix_support(s.platform_support.linux),
            "darwin": unix_support(s.platform_support.darwin),
            "freebsd": unix_support(s.platform_support.freebsd),
            "windows": s.platform_support.windows.as_str(),
        },
        "windows_mapping": match s.windows_mapping {
            None => Value::Null,
            Some(WindowsMapping::ConsoleEvent { convention, event, event_code }) => json!({
                "kind": "console_event", "convention": convention,
                "event": event, "event_code": event_code,
            }),
            Some(WindowsMapping::TerminateProcess { api }) => {
                json!({"kind": "terminate_process", "api": api})
            }
        },
        "shell_presentation_exit_codes": triple(s.shell_presentation_exit_codes),
    });
    if let Some(dt) = s.double_tap_defaults {
        v["double_tap_defaults"] = json!({
            "overridable": dt.overridable,
            "window_seconds": dt.window_seconds,
            "exit_code": dt.exit_code,
        });
    }
    v
}

fn notes_json(n: &[CompatibilityNote]) -> Option<Value> {
    if n.is_empty() {
        return None;
    }
    Some(
        n.iter()
            .map(|n| {
                json!({
                    "implementation": n.implementation,
                    "legacy_behavior": n.legacy_behavior,
                    "disposition": n.disposition,
                })
            })
            .collect(),
    )
}

fn mapping_json(
    src_code: (&str, i32),
    src_name: (&str, &str),
    target: Option<MappedCode>,
    target_keys: (&str, &str),
    notes: &str,
    compat: &[CompatibilityNote],
) -> Value {
    let mut v = json!({
        src_code.0: src_code.1,
        src_name.0: src_name.1,
        "notes": notes,
    });
    match target {
        None => v["disposition"] = json!("unmapped"),
        Some(m) => {
            v["disposition"] = json!("mapped");
            v[target_keys.0] = json!(m.code);
            v[target_keys.1] = json!(m.name);
            v["quality"] = json!(m.quality.as_str());
            v["invertible"] = json!(m.invertible);
        }
    }
    if let Some(n) = notes_json(compat) {
        v["compatibility_notes"] = n;
    }
    v
}

#[test]
fn signals_match_export() {
    let doc = load("signals.data.json");
    assert_eq!(doc["catalog_version"], SIGNALS_CATALOG_VERSION);
    let generated: Vec<Value> = signals().iter().map(signal_json).collect();
    assert_eq!(Value::Array(generated), doc["signals"]);
    let events: Vec<Value> = windows_console_events()
        .iter()
        .map(|e| json!({"name": e.name, "code": e.code}))
        .collect();
    assert_eq!(Value::Array(events), doc["windows_console_events"]);
}

#[test]
fn exit_codes_match_export() {
    let doc = load("exit-codes.data.json");
    let cats: Vec<Value> = exit_categories()
        .iter()
        .map(|c| {
            json!({"id": c.id, "name": c.name, "description": c.description,
                   "range": {"min": c.min, "max": c.max}})
        })
        .collect();
    assert_eq!(Value::Array(cats), doc["categories"]);

    let rows: Vec<Value> = exit_code_table()
        .iter()
        .map(|e| {
            let mut v = json!({"code": e.code, "name": e.name, "category": e.category,
                               "aliases": e.aliases, "description": e.description});
            if let Some(sid) = e.signal_id {
                v["signal_id"] = json!(sid);
            }
            if e.range_exception {
                v["range_exception"] = json!(true);
            }
            v
        })
        .collect();
    assert_eq!(Value::Array(rows), doc["exit_codes"]);

    let sp = shell_presentation();
    let projections: Vec<Value> = sp
        .signal_projections
        .iter()
        .map(|p| {
            json!({"signal_id": p.signal_id, "signal_name": p.signal_name,
                   "exit_code_name": p.exit_code_name, "linux_code": p.codes.linux,
                   "darwin_code": p.codes.darwin, "freebsd_code": p.codes.freebsd})
        })
        .collect();
    assert_eq!(
        json!({"offset": sp.offset, "lossy": sp.lossy, "semantics": sp.semantics,
               "description": sp.description, "signal_projections": projections}),
        doc["shell_presentation"]
    );

    let bsd = bsd_sysexits();
    let b2f: Vec<Value> = bsd
        .bsd_to_fulmen
        .iter()
        .map(|m| {
            mapping_json(
                ("bsd_code", m.bsd_code),
                ("bsd_name", m.bsd_name),
                m.target,
                ("fulmen_code", "fulmen_name"),
                m.notes,
                m.compatibility_notes,
            )
        })
        .collect();
    let f2b: Vec<Value> = bsd
        .fulmen_to_bsd
        .iter()
        .map(|m| {
            mapping_json(
                ("fulmen_code", m.fulmen_code),
                ("fulmen_name", m.fulmen_name),
                m.target,
                ("bsd_code", "bsd_name"),
                m.notes,
                m.compatibility_notes,
            )
        })
        .collect();
    let codes: Vec<Value> = bsd
        .codes
        .iter()
        .map(|b| json!({"code": b.code, "name": b.name, "description": b.description}))
        .collect();
    let coincidences: Vec<Value> = bsd
        .numeric_coincidences
        .iter()
        .map(|n| {
            json!({"code": n.code, "fulmen_name": n.fulmen_name, "bsd_name": n.bsd_name,
                   "equivalent": n.equivalent, "notes": n.notes})
        })
        .collect();
    assert_eq!(
        json!({"profile_id": bsd.profile_id, "description": bsd.description, "codes": codes,
               "bsd_to_fulmen": b2f, "fulmen_to_bsd": f2b,
               "numeric_coincidences": coincidences}),
        doc["bsd_sysexits"]
    );
}

#[test]
fn exit_code_constants_match_rows() {
    // Spot-check that the generated constants and the table agree, including
    // the 17 names the rsfulmen-era `exit_codes` module exported.
    use sysprims_catalog::exit_codes::*;
    for (name, value) in [
        ("EXIT_SUCCESS", EXIT_SUCCESS),
        ("EXIT_FAILURE", EXIT_FAILURE),
        ("EXIT_PORT_IN_USE", EXIT_PORT_IN_USE),
        ("EXIT_CONFIG_INVALID", EXIT_CONFIG_INVALID),
        ("EXIT_HEALTH_CHECK_FAILED", EXIT_HEALTH_CHECK_FAILED),
        ("EXIT_INVALID_ARGUMENT", EXIT_INVALID_ARGUMENT),
        ("EXIT_PERMISSION_DENIED", EXIT_PERMISSION_DENIED),
        ("EXIT_DATA_INVALID", EXIT_DATA_INVALID),
        ("EXIT_USAGE", EXIT_USAGE),
        ("EXIT_AUTHENTICATION_FAILED", EXIT_AUTHENTICATION_FAILED),
        ("EXIT_SIGNAL_INT", EXIT_SIGNAL_INT),
        ("EXIT_SIGNAL_TERM", EXIT_SIGNAL_TERM),
        ("EXIT_SIGNAL_KILL", EXIT_SIGNAL_KILL),
        ("EXIT_TIMEOUT", EXIT_TIMEOUT),
        ("EXIT_TIMEOUT_INTERNAL", EXIT_TIMEOUT_INTERNAL),
        ("EXIT_CANNOT_EXECUTE", EXIT_CANNOT_EXECUTE),
        ("EXIT_NOT_FOUND", EXIT_NOT_FOUND),
    ] {
        assert_eq!(exit_code_by_name(name).unwrap().code, value, "{name}");
    }
}
