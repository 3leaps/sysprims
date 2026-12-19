// SPDX-License-Identifier: MIT OR Apache-2.0

//! PyO3 bindings for the `sysprims-signal` policy reducer.
//!
//! Binds the pure, deterministic Rust reducer once (`(state, event, policy) ->
//! (next_state, effects)`), keeping OS signal registration, timers, and callback
//! execution in the Python host runtime.

use std::sync::Mutex;

use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use serde::{Deserialize, Serialize};
use sysprims_signal::manager::{
    reduce, DoubleTap, Effect, Event, GraceMs, Phase, Policy, PolicyError, ReduceError, State,
};

create_exception!(_sysprims, RawSignalManagerError, PyException);

fn py_policy_err(err: PolicyError) -> PyErr {
    RawSignalManagerError::new_err((err.code().to_string(), err.to_string()))
}

fn py_reduce_err(err: ReduceError) -> PyErr {
    RawSignalManagerError::new_err((err.code().to_string(), err.to_string()))
}

fn py_invalid_err(msg: impl Into<String>) -> PyErr {
    RawSignalManagerError::new_err(("invalid_argument".to_string(), msg.into()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDoubleTap {
    window_ms: u64,
    exit_code: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGraceMs {
    #[serde(default)]
    int: Option<u64>,
    #[serde(default)]
    term: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WirePolicy {
    #[serde(default)]
    subscriptions: Option<Vec<String>>,
    #[serde(default)]
    double_tap: Option<WireDoubleTap>,
    #[serde(default)]
    grace_ms: WireGraceMs,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum WireEvent {
    Signal { id: String, now_ms: u64 },
    Tick { now_ms: u64 },
    ShutdownComplete { now_ms: u64 },
    Stop { now_ms: u64 },
}

#[derive(Debug, Serialize)]
struct WireDoubleTapOut {
    window_ms: u64,
    exit_code: i32,
}

#[derive(Debug, Serialize)]
struct WireGraceMsOut {
    int: Option<u64>,
    term: Option<u64>,
}

#[derive(Debug, Serialize)]
struct WirePolicyOut {
    subscriptions: Vec<&'static str>,
    double_tap: Option<WireDoubleTapOut>,
    grace_ms: WireGraceMsOut,
}

#[derive(Debug, Serialize)]
struct WireStateOut {
    phase: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    signal: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deadline_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_int_ms: Option<u64>,
    clock_ms: u64,
}

#[derive(Debug, Serialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
enum WireEffectOut {
    Deliver { signal: &'static str },
    ShutdownRequested { signal: &'static str },
    ReloadRequested,
    ForceExitRequested { code: i32, reason: &'static str },
    ListenerStopped,
}

#[derive(Debug, Serialize)]
struct WireStepOut {
    state: WireStateOut,
    effects: Vec<WireEffectOut>,
}

fn parse_policy(policy_json: Option<&str>) -> PyResult<Policy> {
    let Some(raw) = policy_json else {
        return Ok(Policy::default());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Policy::default());
    }
    let wire: WirePolicy = serde_json::from_str(trimmed)
        .map_err(|err| py_invalid_err(format!("invalid signal manager policy JSON: {err}")))?;
    let default_subs = ["int", "term"];
    let sub_refs: Vec<&str> = match &wire.subscriptions {
        Some(list) => list.iter().map(String::as_str).collect(),
        None => default_subs.to_vec(),
    };
    let double_tap = wire.double_tap.map(|dt| DoubleTap {
        window_ms: dt.window_ms,
        exit_code: dt.exit_code,
    });
    let grace_ms = GraceMs {
        int: wire.grace_ms.int,
        term: wire.grace_ms.term,
    };
    Policy::new(&sub_refs, double_tap, grace_ms).map_err(py_policy_err)
}

fn policy_to_wire(policy: &Policy) -> WirePolicyOut {
    WirePolicyOut {
        subscriptions: policy.subscriptions().to_vec(),
        double_tap: policy.double_tap().map(|dt| WireDoubleTapOut {
            window_ms: dt.window_ms,
            exit_code: dt.exit_code,
        }),
        grace_ms: WireGraceMsOut {
            int: policy.grace_ms().int,
            term: policy.grace_ms().term,
        },
    }
}

fn state_to_wire(state: &State) -> WireStateOut {
    let (signal, deadline_ms) = match state.phase() {
        Phase::ShuttingDown {
            signal,
            deadline_ms,
        } => (Some(signal), deadline_ms),
        _ => (None, None),
    };
    WireStateOut {
        phase: state.phase().as_str(),
        signal,
        deadline_ms,
        last_int_ms: state.last_int_ms(),
        clock_ms: state.clock_ms(),
    }
}

fn effect_to_wire(effect: Effect) -> WireEffectOut {
    match effect {
        Effect::Deliver { signal } => WireEffectOut::Deliver { signal },
        Effect::ShutdownRequested { signal } => WireEffectOut::ShutdownRequested { signal },
        Effect::ReloadRequested => WireEffectOut::ReloadRequested,
        Effect::ForceExitRequested { code, reason } => WireEffectOut::ForceExitRequested {
            code,
            reason: reason.as_str(),
        },
        Effect::ListenerStopped => WireEffectOut::ListenerStopped,
        _ => WireEffectOut::ListenerStopped,
    }
}

#[pyclass(name = "RawSignalManagerReducer")]
pub struct RawSignalManagerReducer {
    inner: Mutex<(Policy, State)>,
}

#[pymethods]
impl RawSignalManagerReducer {
    #[new]
    #[pyo3(signature = (policy_json = None))]
    fn new(policy_json: Option<&str>) -> PyResult<Self> {
        let policy = parse_policy(policy_json)?;
        Ok(Self {
            inner: Mutex::new((policy, State::new())),
        })
    }

    fn policy_json(&self) -> PyResult<String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| py_invalid_err("signal manager reducer lock poisoned"))?;
        serde_json::to_string(&policy_to_wire(&guard.0))
            .map_err(|err| py_invalid_err(format!("failed to serialize policy: {err}")))
    }

    fn state_json(&self) -> PyResult<String> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| py_invalid_err("signal manager reducer lock poisoned"))?;
        serde_json::to_string(&state_to_wire(&guard.1))
            .map_err(|err| py_invalid_err(format!("failed to serialize state: {err}")))
    }

    fn step(&self, event_json: &str) -> PyResult<String> {
        let wire_event: WireEvent = serde_json::from_str(event_json)
            .map_err(|err| py_invalid_err(format!("invalid signal manager event JSON: {err}")))?;
        let event = match &wire_event {
            WireEvent::Signal { id, now_ms } => Event::Signal {
                id: id.as_str(),
                now_ms: *now_ms,
            },
            WireEvent::Tick { now_ms } => Event::Tick { now_ms: *now_ms },
            WireEvent::ShutdownComplete { now_ms } => Event::ShutdownComplete { now_ms: *now_ms },
            WireEvent::Stop { now_ms } => Event::Stop { now_ms: *now_ms },
        };

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| py_invalid_err("signal manager reducer lock poisoned"))?;
        let (policy, state) = &mut *guard;
        let effects = reduce(state, event, policy).map_err(py_reduce_err)?;
        let out = WireStepOut {
            state: state_to_wire(state),
            effects: effects.into_iter().map(effect_to_wire).collect(),
        };
        serde_json::to_string(&out)
            .map_err(|err| py_invalid_err(format!("failed to serialize step result: {err}")))
    }
}

#[pyfunction]
pub fn signal_manager_double_tap_defaults() -> PyResult<String> {
    let dt = DoubleTap::from_catalog().map_err(py_policy_err)?;
    let out = WireDoubleTapOut {
        window_ms: dt.window_ms,
        exit_code: dt.exit_code,
    };
    serde_json::to_string(&out)
        .map_err(|err| py_invalid_err(format!("failed to serialize double-tap defaults: {err}")))
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "RawSignalManagerError",
        m.py().get_type::<RawSignalManagerError>(),
    )?;
    m.add_class::<RawSignalManagerReducer>()?;
    m.add_function(wrap_pyfunction!(signal_manager_double_tap_defaults, m)?)?;
    Ok(())
}
