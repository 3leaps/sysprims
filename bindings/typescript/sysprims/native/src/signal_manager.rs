// SPDX-License-Identifier: MIT OR Apache-2.0

//! Node-API bindings for the `sysprims-signal` policy reducer.
//!
//! Binds the pure, deterministic Rust reducer once (`(state, event, policy) ->
//! (next_state, effects)`), keeping OS signal registration, timers, and callback
//! execution in the Node/Bun host runtime.

use napi::Error as NapiError;
use napi_derive::napi;
use serde::{Deserialize, Serialize};
use sysprims_signal::manager::{
    reduce, DoubleTap, Effect, Event, GraceMs, Phase, Policy, PolicyError, ReduceError, State,
};

#[napi(object)]
pub struct SysprimsSignalManagerResult {
    pub ok: bool,
    pub data_json: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

fn ok_json(data_json: String) -> SysprimsSignalManagerResult {
    SysprimsSignalManagerResult {
        ok: true,
        data_json: Some(data_json),
        error_code: None,
        error_message: None,
    }
}

fn err_result(code: impl Into<String>, message: impl Into<String>) -> SysprimsSignalManagerResult {
    SysprimsSignalManagerResult {
        ok: false,
        data_json: None,
        error_code: Some(code.into()),
        error_message: Some(message.into()),
    }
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

enum ParsePolicyErr {
    InvalidJson(String),
    Policy(PolicyError),
}

impl ParsePolicyErr {
    fn code(&self) -> &'static str {
        match self {
            ParsePolicyErr::InvalidJson(_) => "invalid_argument",
            ParsePolicyErr::Policy(err) => err.code(),
        }
    }

    fn message(&self) -> String {
        match self {
            ParsePolicyErr::InvalidJson(msg) => msg.clone(),
            ParsePolicyErr::Policy(err) => err.to_string(),
        }
    }
}

fn parse_policy(policy_json: &str) -> Result<Policy, ParsePolicyErr> {
    let trimmed = policy_json.trim();
    if trimmed.is_empty() {
        return Ok(Policy::default());
    }
    let wire: WirePolicy = serde_json::from_str(trimmed).map_err(|err| {
        ParsePolicyErr::InvalidJson(format!("invalid signal manager policy JSON: {err}"))
    })?;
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
    Policy::new(&sub_refs, double_tap, grace_ms).map_err(ParsePolicyErr::Policy)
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

#[napi]
pub fn sysprims_signal_manager_double_tap_defaults() -> SysprimsSignalManagerResult {
    match DoubleTap::from_catalog() {
        Ok(dt) => {
            let out = WireDoubleTapOut {
                window_ms: dt.window_ms,
                exit_code: dt.exit_code,
            };
            match serde_json::to_string(&out) {
                Ok(json) => ok_json(json),
                Err(err) => err_result("internal_error", err.to_string()),
            }
        }
        Err(err) => err_result(err.code(), err.to_string()),
    }
}

#[napi]
pub fn sysprims_signal_manager_validate_policy(policy_json: String) -> SysprimsSignalManagerResult {
    match parse_policy(&policy_json) {
        Ok(policy) => match serde_json::to_string(&policy_to_wire(&policy)) {
            Ok(json) => ok_json(json),
            Err(err) => err_result("internal_error", err.to_string()),
        },
        Err(err) => err_result(err.code(), err.message()),
    }
}

#[napi]
pub struct RawSignalManagerReducer {
    policy: Policy,
    state: State,
}

#[napi]
impl RawSignalManagerReducer {
    #[napi(factory)]
    pub fn create(policy_json: String) -> napi::Result<Self> {
        let policy =
            parse_policy(&policy_json).map_err(|err| NapiError::from_reason(err.message()))?;
        Ok(Self {
            policy,
            state: State::new(),
        })
    }

    #[napi]
    pub fn policy_json(&self) -> String {
        serde_json::to_string(&policy_to_wire(&self.policy)).unwrap_or_else(|_| "{}".to_string())
    }

    #[napi]
    pub fn state_json(&self) -> String {
        serde_json::to_string(&state_to_wire(&self.state)).unwrap_or_else(|_| "{}".to_string())
    }

    #[napi]
    pub fn step(&mut self, event_json: String) -> SysprimsSignalManagerResult {
        let wire_event: WireEvent = match serde_json::from_str(&event_json) {
            Ok(v) => v,
            Err(err) => {
                return err_result(
                    "invalid_argument",
                    format!("invalid signal manager event JSON: {err}"),
                )
            }
        };
        let event = match &wire_event {
            WireEvent::Signal { id, now_ms } => Event::Signal {
                id: id.as_str(),
                now_ms: *now_ms,
            },
            WireEvent::Tick { now_ms } => Event::Tick { now_ms: *now_ms },
            WireEvent::ShutdownComplete { now_ms } => Event::ShutdownComplete { now_ms: *now_ms },
            WireEvent::Stop { now_ms } => Event::Stop { now_ms: *now_ms },
        };
        let effects = match reduce(&mut self.state, event, &self.policy) {
            Ok(effects) => effects,
            Err(err) => return reduce_err_result(err),
        };
        let out = WireStepOut {
            state: state_to_wire(&self.state),
            effects: effects.into_iter().map(effect_to_wire).collect(),
        };
        match serde_json::to_string(&out) {
            Ok(json) => ok_json(json),
            Err(err) => err_result("internal_error", err.to_string()),
        }
    }
}

fn reduce_err_result(err: ReduceError) -> SysprimsSignalManagerResult {
    err_result(err.code(), err.to_string())
}
