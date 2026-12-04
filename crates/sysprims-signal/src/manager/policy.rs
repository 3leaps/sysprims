//! Signal manager policy reducer.
//!
//! Implements section 2 of `docs/design/sysprims-signal/signal-manager-contract.md`.
//! The reducer is pure: no OS calls, no threads, no clock reads. Time arrives
//! with every [`Event`] as a monotonic millisecond count.

use std::fmt;

use sysprims_catalog as catalog;

/// Largest accepted `now_ms`: 2^53 - 1 (contract section 2.1).
pub const MAX_NOW_MS: u64 = (1 << 53) - 1;
/// Smallest accepted double-tap window, in milliseconds (contract section 2.1).
pub const MIN_DOUBLE_TAP_WINDOW_MS: u64 = 1;
/// Largest accepted double-tap window, in milliseconds (contract section 2.1).
pub const MAX_DOUBLE_TAP_WINDOW_MS: u64 = 60_000;
/// Smallest accepted double-tap exit code (contract section 2.1).
pub const MIN_EXIT_CODE: i32 = 1;
/// Largest accepted double-tap exit code (contract section 2.1).
pub const MAX_EXIT_CODE: i32 = 255;
/// Largest accepted grace period, in milliseconds (contract section 2.1).
pub const MAX_GRACE_MS: u64 = 86_400_000;

/// Shutdown signal: interrupt (contract section 2.1).
const INT: &str = "int";
/// Shutdown signal: terminate (contract section 2.1).
const TERM: &str = "term";
/// Reload signal (contract section 2.1).
const HUP: &str = "hup";

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Double-tap configuration: a second `int` within `window_ms` of the previous
/// one forces an exit with `exit_code` (contract sections 2.1 and 2.5 row 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DoubleTap {
    /// Window in milliseconds, `1..=60000`. The boundary is inclusive.
    pub window_ms: u64,
    /// Force-exit code, `1..=255`.
    pub exit_code: i32,
}

impl DoubleTap {
    /// The catalog defaults: the `int` signal's `double_tap_defaults`
    /// (`{2000, 130}` in the pinned catalog), per contract section 2.1.
    ///
    /// Returns [`PolicyError::CatalogDoubleTapMissing`] if the catalog does
    /// not carry the defaults.
    pub fn from_catalog() -> Result<DoubleTap, PolicyError> {
        let defaults = catalog::signal_by_id(INT)
            .and_then(|s| s.double_tap_defaults)
            .ok_or(PolicyError::CatalogDoubleTapMissing)?;
        let window_ms = u64::from(defaults.window_seconds)
            .checked_mul(1000)
            .ok_or(PolicyError::CatalogDoubleTapMissing)?;
        Ok(DoubleTap {
            window_ms,
            exit_code: defaults.exit_code,
        })
    }
}

/// Per-shutdown-signal grace periods (contract section 2.1).
///
/// `None` means no deadline; `Some(0)` forces an exit at once
/// (section 2.5 row 10). Bounds: `0..=86400000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GraceMs {
    /// Grace after an `int` requests shutdown.
    pub int: Option<u64>,
    /// Grace after a `term` requests shutdown.
    pub term: Option<u64>,
}

/// A validated signal manager policy (contract section 2.1).
///
/// The policy is fixed for the lifetime of a manager. It can only be built
/// through [`Policy::new`] or [`Policy::default`], so every instance satisfies
/// the section 2.1 bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Catalog ids, deduplicated, in catalog order.
    subscriptions: Vec<&'static str>,
    double_tap: Option<DoubleTap>,
    grace_ms: GraceMs,
}

impl Default for Policy {
    /// Subscriptions `{int, term}`, no double tap, no grace (contract
    /// section 2.1).
    fn default() -> Self {
        Policy {
            subscriptions: catalog_order(&[INT, TERM]),
            double_tap: None,
            grace_ms: GraceMs::default(),
        }
    }
}

impl Policy {
    /// Build and validate a policy (contract sections 1 and 2.1).
    ///
    /// `subscriptions` are exact catalog signal ids (`"term"`). Duplicates
    /// are merged. Errors:
    ///
    /// - [`PolicyError::EmptySubscriptions`] for an empty set;
    /// - [`PolicyError::UnknownSignal`] for an id outside the catalog;
    /// - [`PolicyError::UncatchableSignal`] for a non-catchable id (`kill`);
    /// - [`PolicyError::DoubleTapWindowOutOfRange`] for `window_ms` outside
    ///   `1..=60000`;
    /// - [`PolicyError::DoubleTapExitCodeOutOfRange`] for `exit_code` outside
    ///   `1..=255`;
    /// - [`PolicyError::DoubleTapWithoutInt`] for a double tap when `int` is
    ///   not subscribed (it could never fire);
    /// - [`PolicyError::GraceOutOfRange`] for a grace above `86400000`.
    ///
    /// Platform receivability (for example `UnsupportedSignal` on Windows,
    /// section 1) is checked by the OS backend at start, not here: the
    /// reducer is the same on every OS.
    pub fn new(
        subscriptions: &[&str],
        double_tap: Option<DoubleTap>,
        grace_ms: GraceMs,
    ) -> Result<Policy, PolicyError> {
        if subscriptions.is_empty() {
            return Err(PolicyError::EmptySubscriptions);
        }
        let mut ids: Vec<&'static str> = Vec::with_capacity(subscriptions.len());
        for &id in subscriptions {
            let sig = catalog::signal_by_id(id)
                .ok_or_else(|| PolicyError::UnknownSignal { id: id.to_owned() })?;
            if !sig.capabilities.catchable {
                return Err(PolicyError::UncatchableSignal { id: sig.id });
            }
            ids.push(sig.id);
        }
        if let Some(dt) = double_tap {
            if !(MIN_DOUBLE_TAP_WINDOW_MS..=MAX_DOUBLE_TAP_WINDOW_MS).contains(&dt.window_ms) {
                return Err(PolicyError::DoubleTapWindowOutOfRange {
                    window_ms: dt.window_ms,
                });
            }
            if !(MIN_EXIT_CODE..=MAX_EXIT_CODE).contains(&dt.exit_code) {
                return Err(PolicyError::DoubleTapExitCodeOutOfRange {
                    exit_code: dt.exit_code,
                });
            }
            if !ids.contains(&INT) {
                return Err(PolicyError::DoubleTapWithoutInt);
            }
        }
        for (signal, grace) in [(INT, grace_ms.int), (TERM, grace_ms.term)] {
            if let Some(g) = grace {
                if g > MAX_GRACE_MS {
                    return Err(PolicyError::GraceOutOfRange {
                        signal,
                        grace_ms: g,
                    });
                }
            }
        }
        Ok(Policy {
            subscriptions: catalog_order(&ids),
            double_tap,
            grace_ms,
        })
    }

    /// Subscribed catalog ids, in catalog order.
    pub fn subscriptions(&self) -> &[&'static str] {
        &self.subscriptions
    }

    /// The double-tap configuration, if enabled.
    pub fn double_tap(&self) -> Option<DoubleTap> {
        self.double_tap
    }

    /// The per-shutdown-signal grace periods.
    pub fn grace_ms(&self) -> GraceMs {
        self.grace_ms
    }

    /// The subscribed catalog id equal to `id`, if any.
    pub fn subscribed(&self, id: &str) -> Option<&'static str> {
        self.subscriptions.iter().copied().find(|s| *s == id)
    }

    fn grace_for(&self, shutdown_signal: &str) -> Option<u64> {
        if shutdown_signal == INT {
            self.grace_ms.int
        } else {
            self.grace_ms.term
        }
    }
}

/// Deduplicate catalog ids and order them as the catalog does.
fn catalog_order(ids: &[&str]) -> Vec<&'static str> {
    catalog::signals()
        .iter()
        .map(|s| s.id)
        .filter(|id| ids.contains(id))
        .collect()
}

/// Policy validation errors (contract sections 1 and 2.1).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The subscription set is empty.
    EmptySubscriptions,
    /// The id is not a catalog signal id.
    UnknownSignal {
        /// The id as supplied.
        id: String,
    },
    /// The catalog signal cannot be caught (`kill`).
    UncatchableSignal {
        /// The catalog id.
        id: &'static str,
    },
    /// `double_tap.window_ms` is outside `1..=60000`.
    DoubleTapWindowOutOfRange {
        /// The rejected window.
        window_ms: u64,
    },
    /// `double_tap.exit_code` is outside `1..=255`.
    DoubleTapExitCodeOutOfRange {
        /// The rejected code.
        exit_code: i32,
    },
    /// A double tap is configured but `int` is not subscribed, so it could
    /// never fire (contract section 2.1).
    DoubleTapWithoutInt,
    /// A grace period exceeds `86400000` ms.
    GraceOutOfRange {
        /// The shutdown signal the grace belongs to.
        signal: &'static str,
        /// The rejected grace.
        grace_ms: u64,
    },
    /// The catalog `int` signal carries no `double_tap_defaults`.
    CatalogDoubleTapMissing,
}

impl PolicyError {
    /// A stable snake_case code for the error kind.
    pub const fn code(&self) -> &'static str {
        match self {
            PolicyError::EmptySubscriptions => "empty_subscriptions",
            PolicyError::UnknownSignal { .. } => "unknown_signal",
            PolicyError::UncatchableSignal { .. } => "uncatchable_signal",
            PolicyError::DoubleTapWindowOutOfRange { .. } => "double_tap_window_out_of_range",
            PolicyError::DoubleTapExitCodeOutOfRange { .. } => "double_tap_exit_code_out_of_range",
            PolicyError::DoubleTapWithoutInt => "double_tap_without_int",
            PolicyError::GraceOutOfRange { .. } => "grace_out_of_range",
            PolicyError::CatalogDoubleTapMissing => "catalog_double_tap_missing",
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::EmptySubscriptions => write!(f, "subscription set is empty"),
            PolicyError::UnknownSignal { id } => write!(f, "unknown signal id: {id:?}"),
            PolicyError::UncatchableSignal { id } => {
                write!(f, "signal {id} cannot be caught and cannot be subscribed")
            }
            PolicyError::DoubleTapWindowOutOfRange { window_ms } => write!(
                f,
                "double-tap window_ms {window_ms} is outside \
                 {MIN_DOUBLE_TAP_WINDOW_MS}..={MAX_DOUBLE_TAP_WINDOW_MS}"
            ),
            PolicyError::DoubleTapExitCodeOutOfRange { exit_code } => write!(
                f,
                "double-tap exit_code {exit_code} is outside {MIN_EXIT_CODE}..={MAX_EXIT_CODE}"
            ),
            PolicyError::DoubleTapWithoutInt => {
                write!(f, "double tap requires int in subscriptions")
            }
            PolicyError::GraceOutOfRange { signal, grace_ms } => {
                write!(f, "grace_ms {grace_ms} for {signal} exceeds {MAX_GRACE_MS}")
            }
            PolicyError::CatalogDoubleTapMissing => {
                write!(f, "catalog int signal carries no double_tap_defaults")
            }
        }
    }
}

impl std::error::Error for PolicyError {}

// ---------------------------------------------------------------------------
// State, events, effects
// ---------------------------------------------------------------------------

/// Reducer phase (contract section 2.2). `Stopped` is terminal.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Phase {
    /// Listening; no shutdown requested.
    #[default]
    Running,
    /// Shutdown was requested by `signal` (`int` or `term`).
    ShuttingDown {
        /// The shutdown signal's catalog id.
        signal: &'static str,
        /// Grace deadline, if the signal has a grace period.
        deadline_ms: Option<u64>,
    },
    /// The listener stopped. Terminal.
    Stopped,
}

impl Phase {
    /// The contract spelling: `running`, `shutting_down` or `stopped`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Phase::Running => "running",
            Phase::ShuttingDown { .. } => "shutting_down",
            Phase::Stopped => "stopped",
        }
    }
}

/// Reducer state (contract section 2.2).
///
/// Fields are read-only outside the reducer, so a state always comes from
/// [`State::new`] followed by [`reduce`] calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct State {
    phase: Phase,
    last_int_ms: Option<u64>,
    clock_ms: u64,
}

impl State {
    /// The initial state: `Running`, no `int` seen, clock at 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The time of the last `int` delivery that did not force an exit.
    pub fn last_int_ms(&self) -> Option<u64> {
        self.last_int_ms
    }

    /// The latest accepted `now_ms`, starting at 0.
    pub fn clock_ms(&self) -> u64 {
        self.clock_ms
    }
}

/// Reducer input (contract section 2.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Event<'a> {
    /// An OS delivery or an injected test delivery. An id that is not a
    /// subscribed catalog id, including one outside the catalog, is ignored
    /// (section 2.5 row 8) apart from advancing the clock.
    Signal {
        /// Catalog signal id (`"term"`).
        id: &'a str,
        /// Monotonic milliseconds.
        now_ms: u64,
    },
    /// The backend's wake while a deadline is pending.
    Tick {
        /// Monotonic milliseconds.
        now_ms: u64,
    },
    /// The application finished its shutdown work.
    ShutdownComplete {
        /// Monotonic milliseconds.
        now_ms: u64,
    },
    /// A listener stop was requested.
    Stop {
        /// Monotonic milliseconds.
        now_ms: u64,
    },
}

impl Event<'_> {
    /// The event's `now_ms`.
    pub const fn now_ms(&self) -> u64 {
        match *self {
            Event::Signal { now_ms, .. }
            | Event::Tick { now_ms }
            | Event::ShutdownComplete { now_ms }
            | Event::Stop { now_ms } => now_ms,
        }
    }
}

/// Why a force exit was requested (contract section 2.4).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForceExitReason {
    /// A second `int` within the double-tap window (row 9).
    DoubleTap,
    /// The shutdown grace deadline passed (row 4).
    GraceExpired,
    /// The shutdown signal has a zero grace (row 10).
    ZeroGrace,
}

impl ForceExitReason {
    /// The contract spelling: `double_tap`, `grace_expired` or `zero_grace`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ForceExitReason::DoubleTap => "double_tap",
            ForceExitReason::GraceExpired => "grace_expired",
            ForceExitReason::ZeroGrace => "zero_grace",
        }
    }
}

/// Reducer output, in emission order (contract section 2.4).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    /// Run the registered handlers for the signal.
    Deliver {
        /// Catalog signal id.
        signal: &'static str,
    },
    /// The application should begin shutting down.
    ShutdownRequested {
        /// The shutdown signal's catalog id.
        signal: &'static str,
    },
    /// The application should reload (`hup`).
    ReloadRequested,
    /// The process should exit now with `code`. The reducer only reports
    /// this; an opt-in exit adapter acts on it (section 3).
    ForceExitRequested {
        /// Exit code.
        code: i32,
        /// Why.
        reason: ForceExitReason,
    },
    /// The listener stopped: release registrations and process ownership.
    /// Emitted on every transition into `Stopped`.
    ListenerStopped,
}

/// Reducer errors. Every error leaves the state unchanged.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReduceError {
    /// `now_ms` exceeds [`MAX_NOW_MS`] (section 2.5 row 1).
    TimeOutOfRange {
        /// The rejected time.
        now_ms: u64,
    },
    /// The catalog has no exit-code row for the shutdown signal
    /// (section 2.1, force-exit codes).
    MissingExitCode {
        /// The shutdown signal's catalog id.
        signal: &'static str,
    },
    /// `now_ms + grace_ms` overflowed. Unreachable under the section 2.1
    /// bounds; a deadline is never wrapped.
    DeadlineOverflow,
}

impl ReduceError {
    /// The contract spelling of the error (`time_out_of_range`).
    pub const fn code(&self) -> &'static str {
        match self {
            ReduceError::TimeOutOfRange { .. } => "time_out_of_range",
            ReduceError::MissingExitCode { .. } => "missing_exit_code",
            ReduceError::DeadlineOverflow => "deadline_overflow",
        }
    }
}

impl fmt::Display for ReduceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReduceError::TimeOutOfRange { now_ms } => {
                write!(f, "now_ms {now_ms} exceeds MAX_NOW_MS {MAX_NOW_MS}")
            }
            ReduceError::MissingExitCode { signal } => {
                write!(f, "catalog has no exit-code row for signal {signal}")
            }
            ReduceError::DeadlineOverflow => {
                write!(f, "shutdown deadline exceeds MAX_NOW_MS {MAX_NOW_MS}")
            }
        }
    }
}

impl std::error::Error for ReduceError {}

// ---------------------------------------------------------------------------
// Reducer
// ---------------------------------------------------------------------------

/// The force-exit code for a shutdown signal: the catalog exit-code row whose
/// `signal_id` is the signal (`int` -> 130, `term` -> 143), per contract
/// section 2.1.
fn shutdown_exit_code(signal: &'static str) -> Result<i32, ReduceError> {
    catalog::exit_code_table()
        .iter()
        .find(|row| row.signal_id == Some(signal))
        .map(|row| row.code)
        .ok_or(ReduceError::MissingExitCode { signal })
}

/// Apply one event (contract section 2.5).
///
/// Rows are evaluated top to bottom and the first match wins. Effects are
/// returned in the section 2.4 emission order. On error the state is left
/// unchanged.
pub fn reduce(
    state: &mut State,
    event: Event<'_>,
    policy: &Policy,
) -> Result<Vec<Effect>, ReduceError> {
    let now_ms = event.now_ms();
    // Row 1.
    if now_ms > MAX_NOW_MS {
        return Err(ReduceError::TimeOutOfRange { now_ms });
    }
    // Row 2.
    if state.phase == Phase::Stopped {
        return Ok(Vec::new());
    }
    // Work on a copy and commit only on success, so no error path can leave a
    // partial update behind.
    let mut next = *state;
    // Row 3: clamp a reversed timestamp; time never moves backwards.
    let t = now_ms.max(next.clock_ms);
    next.clock_ms = t;
    let effects = step(&mut next, event, t, policy)?;
    *state = next;
    Ok(effects)
}

/// Rows 4 to 13 of the section 2.5 decision table, at clamped time `t`.
fn step(
    state: &mut State,
    event: Event<'_>,
    t: u64,
    policy: &Policy,
) -> Result<Vec<Effect>, ReduceError> {
    // Row 4: an already-due grace deadline wins over every event type.
    if let Phase::ShuttingDown {
        signal,
        deadline_ms: Some(deadline),
    } = state.phase
    {
        if t >= deadline {
            let code = shutdown_exit_code(signal)?;
            state.phase = Phase::Stopped;
            return Ok(vec![
                Effect::ForceExitRequested {
                    code,
                    reason: ForceExitReason::GraceExpired,
                },
                Effect::ListenerStopped,
            ]);
        }
    }

    let id = match event {
        // Row 5.
        Event::Stop { .. } => {
            state.phase = Phase::Stopped;
            return Ok(vec![Effect::ListenerStopped]);
        }
        Event::ShutdownComplete { .. } => {
            // Row 6.
            if matches!(state.phase, Phase::ShuttingDown { .. }) {
                state.phase = Phase::Stopped;
                return Ok(vec![Effect::ListenerStopped]);
            }
            // Row 7 (completion in running).
            return Ok(Vec::new());
        }
        // Row 7 (any tick).
        Event::Tick { .. } => return Ok(Vec::new()),
        Event::Signal { id, .. } => id,
    };

    // Row 8.
    let Some(signal) = policy.subscribed(id) else {
        return Ok(Vec::new());
    };

    // Row 9: double tap.
    if signal == INT {
        if let (Some(dt), Some(last)) = (policy.double_tap, state.last_int_ms) {
            if t.saturating_sub(last) <= dt.window_ms {
                state.phase = Phase::Stopped;
                return Ok(vec![
                    Effect::Deliver { signal },
                    Effect::ForceExitRequested {
                        code: dt.exit_code,
                        reason: ForceExitReason::DoubleTap,
                    },
                    Effect::ListenerStopped,
                ]);
            }
        }
    }

    let running = state.phase == Phase::Running;
    let effects = if running && (signal == INT || signal == TERM) {
        match policy.grace_for(signal) {
            // Row 10.
            Some(0) => {
                let code = shutdown_exit_code(signal)?;
                state.phase = Phase::Stopped;
                return Ok(vec![
                    Effect::Deliver { signal },
                    Effect::ShutdownRequested { signal },
                    Effect::ForceExitRequested {
                        code,
                        reason: ForceExitReason::ZeroGrace,
                    },
                    Effect::ListenerStopped,
                ]);
            }
            // Row 11.
            grace => {
                let deadline_ms = match grace {
                    // A deadline past MAX_NOW_MS could never be reached by
                    // an accepted event (section 2.1).
                    Some(g) => Some(
                        t.checked_add(g)
                            .filter(|&d| d <= MAX_NOW_MS)
                            .ok_or(ReduceError::DeadlineOverflow)?,
                    ),
                    None => None,
                };
                state.phase = Phase::ShuttingDown {
                    signal,
                    deadline_ms,
                };
                vec![
                    Effect::Deliver { signal },
                    Effect::ShutdownRequested { signal },
                ]
            }
        }
    } else if running && signal == HUP {
        // Row 12.
        vec![Effect::Deliver { signal }, Effect::ReloadRequested]
    } else {
        // Row 13.
        vec![Effect::Deliver { signal }]
    };

    // An `int` that reached row 9 or later without forcing an exit opens a
    // new double-tap window.
    if signal == INT {
        state.last_int_ms = Some(t);
    }
    Ok(effects)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(window_ms: u64, exit_code: i32) -> Option<DoubleTap> {
        Some(DoubleTap {
            window_ms,
            exit_code,
        })
    }

    #[test]
    fn default_policy_is_int_term_without_double_tap_or_grace() {
        let p = Policy::default();
        assert_eq!(p.subscriptions(), &["int", "term"]);
        assert_eq!(p.double_tap(), None);
        assert_eq!(p.grace_ms(), GraceMs::default());
        assert_eq!(
            Policy::new(&["term", "int"], None, GraceMs::default()).unwrap(),
            p
        );
    }

    #[test]
    fn double_tap_from_catalog_reads_int_defaults() {
        let d = DoubleTap::from_catalog().unwrap();
        assert_eq!(
            d,
            DoubleTap {
                window_ms: 2000,
                exit_code: 130
            }
        );
        let defaults = catalog::signal_by_id("int")
            .unwrap()
            .double_tap_defaults
            .unwrap();
        assert_eq!(d.window_ms, u64::from(defaults.window_seconds) * 1000);
        assert_eq!(d.exit_code, defaults.exit_code);
        Policy::new(&["int"], Some(d), GraceMs::default()).unwrap();
    }

    #[test]
    fn shutdown_exit_codes_come_from_catalog_rows() {
        assert_eq!(
            shutdown_exit_code("int"),
            Ok(catalog::exit_code_by_name("EXIT_SIGNAL_INT").unwrap().code)
        );
        assert_eq!(
            shutdown_exit_code("term"),
            Ok(catalog::exit_code_by_name("EXIT_SIGNAL_TERM").unwrap().code)
        );
        assert_eq!(shutdown_exit_code("int"), Ok(130));
        assert_eq!(shutdown_exit_code("term"), Ok(143));
    }

    #[test]
    fn rejects_empty_subscriptions() {
        assert_eq!(
            Policy::new(&[], None, GraceMs::default()),
            Err(PolicyError::EmptySubscriptions)
        );
    }

    #[test]
    fn rejects_unknown_signal() {
        for id in ["sigterm", "TERM", "SIGTERM", "", "nope"] {
            assert_eq!(
                Policy::new(&["int", id], None, GraceMs::default()),
                Err(PolicyError::UnknownSignal { id: id.to_owned() }),
                "{id:?}"
            );
        }
    }

    #[test]
    fn rejects_uncatchable_signal() {
        let err = Policy::new(&["int", "kill"], None, GraceMs::default()).unwrap_err();
        assert_eq!(err, PolicyError::UncatchableSignal { id: "kill" });
        assert_eq!(err.code(), "uncatchable_signal");
        for s in catalog::signals() {
            let r = Policy::new(&[s.id], None, GraceMs::default());
            assert_eq!(r.is_ok(), s.capabilities.catchable, "{}", s.id);
        }
    }

    #[test]
    fn duplicates_merge() {
        let p = Policy::new(&["term", "term", "int"], None, GraceMs::default()).unwrap();
        assert_eq!(p.subscriptions(), &["int", "term"]);
    }

    #[test]
    fn double_tap_window_bounds() {
        for w in [0, MAX_DOUBLE_TAP_WINDOW_MS + 1, u64::MAX] {
            assert_eq!(
                Policy::new(&["int"], dt(w, 130), GraceMs::default()),
                Err(PolicyError::DoubleTapWindowOutOfRange { window_ms: w })
            );
        }
        for w in [MIN_DOUBLE_TAP_WINDOW_MS, MAX_DOUBLE_TAP_WINDOW_MS] {
            Policy::new(&["int"], dt(w, 130), GraceMs::default()).unwrap();
        }
    }

    #[test]
    fn double_tap_exit_code_bounds() {
        for c in [0, -1, MAX_EXIT_CODE + 1, i32::MIN, i32::MAX] {
            assert_eq!(
                Policy::new(&["int"], dt(2000, c), GraceMs::default()),
                Err(PolicyError::DoubleTapExitCodeOutOfRange { exit_code: c })
            );
        }
        for c in [MIN_EXIT_CODE, MAX_EXIT_CODE] {
            Policy::new(&["int"], dt(2000, c), GraceMs::default()).unwrap();
        }
    }

    #[test]
    fn rejects_double_tap_without_int() {
        for subs in [&["term"][..], &["hup", "term"][..], &["usr1"][..]] {
            let err = Policy::new(subs, dt(2000, 130), GraceMs::default()).unwrap_err();
            assert_eq!(err, PolicyError::DoubleTapWithoutInt, "{subs:?}");
            assert_eq!(err.code(), "double_tap_without_int");
        }
        // Without a double tap the same subscriptions are fine.
        Policy::new(&["term"], None, GraceMs::default()).unwrap();
        Policy::new(&["term", "int"], dt(2000, 130), GraceMs::default()).unwrap();
    }

    #[test]
    fn grace_bounds() {
        for g in [MAX_GRACE_MS + 1, u64::MAX] {
            assert_eq!(
                Policy::new(
                    &["int", "term"],
                    None,
                    GraceMs {
                        int: Some(g),
                        term: None
                    }
                ),
                Err(PolicyError::GraceOutOfRange {
                    signal: "int",
                    grace_ms: g
                })
            );
            assert_eq!(
                Policy::new(
                    &["int", "term"],
                    None,
                    GraceMs {
                        int: None,
                        term: Some(g)
                    }
                ),
                Err(PolicyError::GraceOutOfRange {
                    signal: "term",
                    grace_ms: g
                })
            );
        }
        Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: Some(0),
                term: Some(MAX_GRACE_MS),
            },
        )
        .unwrap();
    }

    #[test]
    fn error_leaves_state_unchanged() {
        let p = Policy::default();
        let mut s = State::new();
        reduce(
            &mut s,
            Event::Signal {
                id: "int",
                now_ms: 5,
            },
            &p,
        )
        .unwrap();
        let before = s;
        let err = reduce(
            &mut s,
            Event::Tick {
                now_ms: MAX_NOW_MS + 1,
            },
            &p,
        )
        .unwrap_err();
        assert_eq!(err.code(), "time_out_of_range");
        assert_eq!(s, before);
    }

    #[test]
    fn deadline_past_ceiling_is_refused_and_state_unchanged() {
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: Some(10),
                term: Some(10),
            },
        )
        .unwrap();
        let mut s = State::new();
        let before = s;
        let err = reduce(&mut s, sig("term", MAX_NOW_MS - 9), &p).unwrap_err();
        assert_eq!(err.code(), "deadline_overflow");
        assert_eq!(s, before);
        // A deadline exactly at the ceiling is accepted and reachable.
        let effects = reduce(&mut s, sig("term", MAX_NOW_MS - 10), &p).unwrap();
        assert_eq!(effects.len(), 2);
        let effects = reduce(&mut s, Event::Tick { now_ms: MAX_NOW_MS }, &p).unwrap();
        assert!(matches!(
            effects[0],
            Effect::ForceExitRequested {
                reason: ForceExitReason::GraceExpired,
                ..
            }
        ));
        assert_eq!(s.phase(), Phase::Stopped);
    }

    fn sig(id: &str, now_ms: u64) -> Event<'_> {
        Event::Signal { id, now_ms }
    }

    // Row 3: the double-tap window is measured from the clamped time, and
    // the clamped time is what a non-exiting `int` records.
    #[test]
    fn clamp_applies_to_double_tap_window() {
        let p = Policy::new(&["int", "term"], dt(2000, 130), GraceMs::default()).unwrap();
        let mut s = State::new();
        reduce(&mut s, sig("int", 0), &p).unwrap();
        assert_eq!(reduce(&mut s, Event::Tick { now_ms: 5000 }, &p), Ok(vec![]));
        // Clamped to 5000: 5000 - 0 is outside the window.
        assert_eq!(
            reduce(&mut s, sig("int", 1000), &p),
            Ok(vec![Effect::Deliver { signal: "int" }])
        );
        assert_eq!(s.clock_ms(), 5000);
        assert_eq!(s.last_int_ms(), Some(5000));
        assert_eq!(
            reduce(&mut s, sig("int", 7000), &p),
            Ok(vec![
                Effect::Deliver { signal: "int" },
                Effect::ForceExitRequested {
                    code: 130,
                    reason: ForceExitReason::DoubleTap
                },
                Effect::ListenerStopped,
            ])
        );
    }

    // Row 3: a reversed shutdown signal computes its deadline from the
    // clamped time, never from the earlier timestamp.
    #[test]
    fn clamp_applies_to_deadline_base() {
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: None,
                term: Some(1000),
            },
        )
        .unwrap();
        let mut s = State::new();
        assert_eq!(reduce(&mut s, Event::Tick { now_ms: 5000 }, &p), Ok(vec![]));
        reduce(&mut s, sig("term", 1000), &p).unwrap();
        assert_eq!(
            s.phase(),
            Phase::ShuttingDown {
                signal: "term",
                deadline_ms: Some(6000)
            }
        );
        assert_eq!(reduce(&mut s, Event::Tick { now_ms: 5999 }, &p), Ok(vec![]));
        assert_eq!(
            reduce(&mut s, Event::Tick { now_ms: 6000 }, &p),
            Ok(vec![
                Effect::ForceExitRequested {
                    code: 143,
                    reason: ForceExitReason::GraceExpired
                },
                Effect::ListenerStopped,
            ])
        );
    }

    // Row 2 precedes row 3: a stopped state ignores events and keeps its clock.
    #[test]
    fn stopped_is_terminal_and_keeps_clock() {
        let p = Policy::default();
        let mut s = State::new();
        reduce(&mut s, Event::Stop { now_ms: 10 }, &p).unwrap();
        let before = s;
        for ev in [
            sig("term", 20),
            sig("int", 30),
            Event::Tick { now_ms: 40 },
            Event::ShutdownComplete { now_ms: 50 },
            Event::Stop { now_ms: 60 },
        ] {
            assert_eq!(reduce(&mut s, ev, &p), Ok(vec![]));
        }
        assert_eq!(s, before);
    }
}
