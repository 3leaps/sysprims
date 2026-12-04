//! Runs the shared signal manager reducer vectors
//! (`testdata/conformance/signal-manager/reducer.vectors.json`) against the
//! Rust reducer. The pure-Go `signal` package runs the same file.
//!
//! `SIGNAL_MANAGER_VECTORS` overrides the vector path.

use std::path::PathBuf;

use serde_json::{json, Value};
use sysprims_signal::manager::{
    reduce, DoubleTap, Effect, Event, GraceMs, Policy, State, MAX_NOW_MS,
};

const EXPECTED_VECTORS: usize = 35;

fn vectors_path() -> PathBuf {
    if let Ok(p) = std::env::var("SIGNAL_MANAGER_VECTORS") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/conformance/signal-manager/reducer.vectors.json")
}

fn load() -> Value {
    let path = vectors_path();
    let raw =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn opt_u64(v: &Value) -> Option<u64> {
    if v.is_null() {
        None
    } else {
        Some(v.as_u64().expect("unsigned integer or null"))
    }
}

fn policy_from(v: &Value) -> Policy {
    let subs: Vec<&str> = v["subscriptions"]
        .as_array()
        .expect("subscriptions array")
        .iter()
        .map(|s| s.as_str().expect("subscription id"))
        .collect();
    let double_tap = if v["double_tap"].is_null() {
        None
    } else {
        Some(DoubleTap {
            window_ms: v["double_tap"]["window_ms"].as_u64().expect("window_ms"),
            exit_code: i32::try_from(v["double_tap"]["exit_code"].as_i64().expect("exit_code"))
                .expect("exit_code fits i32"),
        })
    };
    let grace = GraceMs {
        int: opt_u64(&v["grace_ms"]["int"]),
        term: opt_u64(&v["grace_ms"]["term"]),
    };
    Policy::new(&subs, double_tap, grace).expect("vector policy is valid")
}

fn event_from(v: &Value) -> Event<'_> {
    let now_ms = v["now_ms"].as_u64().expect("now_ms");
    match v["type"].as_str().expect("event type") {
        "signal" => Event::Signal {
            id: v["id"].as_str().expect("signal id"),
            now_ms,
        },
        "tick" => Event::Tick { now_ms },
        "shutdown_complete" => Event::ShutdownComplete { now_ms },
        "stop" => Event::Stop { now_ms },
        other => panic!("unknown event type {other}"),
    }
}

fn effect_json(e: &Effect) -> Value {
    match *e {
        Effect::Deliver { signal } => json!({"effect": "deliver", "signal": signal}),
        Effect::ShutdownRequested { signal } => {
            json!({"effect": "shutdown_requested", "signal": signal})
        }
        Effect::ReloadRequested => json!({"effect": "reload_requested"}),
        Effect::ForceExitRequested { code, reason } => json!({
            "effect": "force_exit_requested",
            "code": code,
            "reason": reason.as_str(),
        }),
        Effect::ListenerStopped => json!({"effect": "listener_stopped"}),
        _ => panic!("unhandled effect {e:?}"),
    }
}

#[test]
fn reducer_vectors() {
    let doc = load();
    assert_eq!(doc["suite"], "signal-manager-reducer");
    assert_eq!(doc["max_now_ms"].as_u64(), Some(MAX_NOW_MS));

    // The exit codes the vectors assume are the catalog's.
    for (id, code) in doc["exit_codes"].as_object().expect("exit_codes") {
        let row = sysprims_signal::catalog::exit_code_table()
            .iter()
            .find(|r| r.signal_id == Some(id.as_str()))
            .unwrap_or_else(|| panic!("catalog exit-code row for {id}"));
        assert_eq!(
            Some(i64::from(row.code)),
            code.as_i64(),
            "exit code for {id}"
        );
    }

    let vectors = doc["vectors"].as_array().expect("vectors");
    assert_eq!(
        vectors.len(),
        EXPECTED_VECTORS,
        "vector count changed; review the new vectors"
    );

    let mut steps_run = 0usize;
    for v in vectors {
        let vid = v["id"].as_str().expect("vector id");
        let policy = policy_from(&v["policy"]);
        let mut state = State::new();
        for (i, step) in v["steps"].as_array().expect("steps").iter().enumerate() {
            let event = event_from(&step["event"]);
            let before = state;
            match reduce(&mut state, event, &policy) {
                Ok(effects) => {
                    assert!(
                        step.get("error").is_none(),
                        "{vid} step {i}: expected error {}, got effects {effects:?}",
                        step["error"]
                    );
                    let got: Vec<Value> = effects.iter().map(effect_json).collect();
                    let want = step["effects"].as_array().expect("effects");
                    assert_eq!(&got, want, "{vid} step {i}: effects");
                }
                Err(err) => {
                    assert_eq!(
                        Some(err.code()),
                        step["error"].as_str(),
                        "{vid} step {i}: error"
                    );
                    assert_eq!(state, before, "{vid} step {i}: error changed the state");
                }
            }
            steps_run += 1;
        }
        assert_eq!(
            state.phase().as_str(),
            v["final_phase"].as_str().expect("final_phase"),
            "{vid}: final phase"
        );
    }
    assert!(steps_run >= EXPECTED_VECTORS);
}
