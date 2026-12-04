//! Signal manager: the receiving side of `sysprims-signal`.
//!
//! Implements `docs/design/sysprims-signal/signal-manager-contract.md`:
//!
//! - the **policy reducer** (section 2): pure and deterministic. It registers
//!   nothing, reads no clock, spawns no thread and sends no signal. It turns
//!   [`Event`]s into [`Effect`]s under a validated [`Policy`], and is pinned
//!   by the shared vectors in
//!   `testdata/conformance/signal-manager/reducer.vectors.json`, which the
//!   pure-Go `signal` package runs as well;
//! - the **runtime** and native **OS backends** (section 3): [`SignalManager`]
//!   owns process-global signal registration, runs the reducer on a dispatch
//!   thread and runs user callbacks on a separate callback worker. No user
//!   callback ever runs inside an OS signal handler.

mod policy;
#[cfg(any(unix, windows))]
mod runtime;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

pub use policy::{
    reduce, DoubleTap, Effect, Event, ForceExitReason, GraceMs, Phase, Policy, PolicyError,
    ReduceError, State, MAX_DOUBLE_TAP_WINDOW_MS, MAX_EXIT_CODE, MAX_GRACE_MS, MAX_NOW_MS,
    MIN_DOUBLE_TAP_WINDOW_MS, MIN_EXIT_CODE,
};
#[cfg(any(unix, windows))]
pub use runtime::{
    Diagnostic, ExitAdapter, ManagerError, Readiness, Registration, SignalManager, StopHandle,
};
