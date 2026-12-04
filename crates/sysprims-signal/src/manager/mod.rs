//! Signal manager: the receiving side of `sysprims-signal`.
//!
//! This module currently provides the **policy reducer** of the signal
//! manager contract (`docs/design/sysprims-signal/signal-manager-contract.md`,
//! section 2). The reducer is pure and deterministic: it registers nothing,
//! reads no clock, spawns no thread and sends no signal. It turns
//! [`Event`]s into [`Effect`]s under a validated [`Policy`], and is pinned by
//! the shared vectors in
//! `testdata/conformance/signal-manager/reducer.vectors.json`, which the
//! pure-Go `signal` package runs as well.

mod policy;

pub use policy::{
    reduce, DoubleTap, Effect, Event, ForceExitReason, GraceMs, Phase, Policy, PolicyError,
    ReduceError, State, MAX_DOUBLE_TAP_WINDOW_MS, MAX_EXIT_CODE, MAX_GRACE_MS, MAX_NOW_MS,
    MIN_DOUBLE_TAP_WINDOW_MS, MIN_EXIT_CODE,
};
