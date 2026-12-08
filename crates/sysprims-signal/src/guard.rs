// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signal handling for guard loops.
//!
//! [`GuardSignals`] runs a [`SignalManager`] with a stop-flag pattern suited
//! to tick-based guard loops: `int` and `term` set a shared flag, and the loop
//! polls [`GuardSignals::should_stop`] between ticks.
//!
//! # One guard per process
//!
//! At most one signal manager is active per process (see
//! `docs/design/sysprims-signal/signal-manager-contract.md`, section 3), so
//! at most one `GuardSignals` can be alive at a time. A second
//! [`GuardSignals::start`] while one is alive fails. Dropping the first one
//! releases the process registration, after which a new one can start.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};

use sysprims_core::{SysprimsError, SysprimsResult};

use crate::manager::{
    DoubleTap, ExitAdapter, GraceMs, ManagerError, Policy, Registration, SignalManager, StopHandle,
};

/// State shared between [`GuardSignals`], its handlers, its shutdown hook and
/// its stop handles.
struct GuardShared {
    stop_flag: Arc<AtomicBool>,
    /// `true` once the guard is finished. The shutdown hook blocks until it
    /// is set.
    finished: Mutex<bool>,
    finished_cv: Condvar,
}

impl GuardShared {
    fn new() -> Self {
        GuardShared {
            stop_flag: Arc::new(AtomicBool::new(false)),
            finished: Mutex::new(false),
            finished_cv: Condvar::new(),
        }
    }

    fn set_stop_flag(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }

    /// Release the shutdown-hook latch. Idempotent.
    fn finish(&self) {
        let mut finished = self.finished.lock().unwrap_or_else(PoisonError::into_inner);
        *finished = true;
        self.finished_cv.notify_all();
    }

    /// Block until [`finish`](Self::finish) was called.
    fn wait_finished(&self) {
        let mut finished = self.finished.lock().unwrap_or_else(PoisonError::into_inner);
        while !*finished {
            finished = self
                .finished_cv
                .wait(finished)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Write-only handle to a guard stop flag.
///
/// Can only set the flag to `true` (request stop). Cannot read or reset it.
/// This prevents external callers from observing or clearing internal state.
/// It does not stop the signal manager; use [`GuardStopRequest`] for that.
#[derive(Clone)]
pub struct StopFlagHandle(Arc<AtomicBool>);

impl StopFlagHandle {
    /// Set the stop flag to `true`.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl fmt::Debug for StopFlagHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StopFlagHandle")
    }
}

/// A cloneable, thread-safe handle that stops a [`GuardSignals`] without a
/// reference to it.
///
/// [`stop`](Self::stop) has the same effect as
/// [`GuardSignals::request_stop`]. The handle stays valid after the
/// `GuardSignals` is dropped; calling it then does nothing harmful.
#[derive(Clone)]
pub struct GuardStopRequest {
    shared: Arc<GuardShared>,
    manager: StopHandle,
}

impl GuardStopRequest {
    /// Set the stop flag, release the shutdown hook and stop the signal
    /// manager. Never blocks.
    pub fn stop(&self) {
        self.shared.set_stop_flag();
        self.shared.finish();
        self.manager.stop();
    }
}

impl fmt::Debug for GuardStopRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardStopRequest")
    }
}

/// Signal controller for guard-style tick loops.
///
/// [`start`](Self::start) runs a [`SignalManager`] subscribed to `int` and
/// `term`, with no grace period and the catalog double-tap defaults
/// (2 seconds, exit code 130). Either signal sets the flag that
/// [`should_stop`](Self::should_stop) reports.
///
/// # Shutdown and double tap
///
/// After the first `int` or `term`, the manager's shutdown hook blocks until
/// this `GuardSignals` is finished: [`request_stop`](Self::request_stop),
/// [`GuardStopRequest::stop`], or drop. Until then the signal listener stays
/// active, so a second `int` (Ctrl+C) within the double-tap window forces an
/// exit.
///
/// **The forced exit calls [`std::process::exit`] with code 130** (the
/// manager's [`ExitAdapter::Process`]). It runs no destructors and no
/// shutdown hooks. This is deliberate: it is the escape hatch for a guard
/// loop that does not stop promptly.
///
/// Once the guard is finished, the listener stops and the default signal
/// dispositions are restored.
///
/// # One per process
///
/// Only one `GuardSignals` (or other active [`SignalManager`]) can be alive
/// in a process at a time. [`start`](Self::start) fails while another is
/// alive.
///
/// # Drop
///
/// Dropping `GuardSignals` releases the shutdown hook, stops the manager and
/// joins its dispatch thread. It does not wait for signals.
///
/// # Example
///
/// ```no_run
/// use std::time::Duration;
/// use sysprims_core::time::Tick;
/// use sysprims_signal::guard::GuardSignals;
///
/// let signals = GuardSignals::start().unwrap();
/// let mut tick = Tick::new(Duration::from_secs(5)).unwrap();
/// while !signals.should_stop() {
///     // do guard work …
///     tick.sleep_until_next();
/// }
/// ```
pub struct GuardSignals {
    shared: Arc<GuardShared>,
    // Dropped after `manager` is stopped; removing them after that is a no-op.
    _registrations: [Registration; 2],
    manager: SignalManager,
}

impl GuardSignals {
    /// Register the `int` and `term` handlers and the shutdown hook, install
    /// the process exit adapter and start the signal manager.
    ///
    /// Errors (all [`SysprimsError::Internal`]):
    ///
    /// - another signal manager is already active in this process (for
    ///   example another `GuardSignals` that has not been dropped);
    /// - the manager could not be configured or started (for example a
    ///   foreign handler already owns `int` or `term`, or an OS call failed).
    pub fn start() -> SysprimsResult<Self> {
        let double_tap = DoubleTap::from_catalog()
            .map_err(|e| SysprimsError::internal(format!("guard signals: {e}")))?;
        let policy = Policy::new(&["int", "term"], Some(double_tap), GraceMs::default())
            .map_err(|e| SysprimsError::internal(format!("guard signals policy: {e}")))?;
        let manager = SignalManager::new(policy);
        let shared = Arc::new(GuardShared::new());

        let int_reg = {
            let shared = Arc::clone(&shared);
            manager
                .handle("int", move |_| shared.set_stop_flag())
                .map_err(|e| map_manager_error("int handler", e))?
        };
        let term_reg = {
            let shared = Arc::clone(&shared);
            manager
                .handle("term", move |_| shared.set_stop_flag())
                .map_err(|e| map_manager_error("term handler", e))?
        };

        // Keep the listener active until the guard is finished, so a second
        // Ctrl+C can still force an exit while the loop winds down.
        {
            let shared = Arc::clone(&shared);
            manager.on_shutdown(move || shared.wait_finished());
        }

        manager.set_exit_adapter(ExitAdapter::Process);

        manager.start().map_err(|e| map_manager_error("start", e))?;

        Ok(Self {
            shared,
            _registrations: [int_reg, term_reg],
            manager,
        })
    }

    /// Whether a shutdown signal was received or a stop was requested.
    #[inline]
    pub fn should_stop(&self) -> bool {
        self.shared.stop_flag.load(Ordering::SeqCst)
    }

    /// Request stop (for programmatic shutdown, for example after
    /// max-iterations). Sets the stop flag, releases the shutdown hook and
    /// stops the signal manager. Never blocks.
    pub fn request_stop(&self) {
        self.shared.set_stop_flag();
        self.shared.finish();
        self.manager.stop();
    }

    /// A write-only handle to the stop flag. It sets the flag only; it does
    /// not stop the signal manager.
    pub fn stop_flag_handle(&self) -> StopFlagHandle {
        StopFlagHandle(Arc::clone(&self.shared.stop_flag))
    }

    /// A cloneable handle that does what [`request_stop`](Self::request_stop)
    /// does, from any thread.
    pub fn stop_handle(&self) -> GuardStopRequest {
        GuardStopRequest {
            shared: Arc::clone(&self.shared),
            manager: self.manager.stop_handle(),
        }
    }

    /// The underlying signal manager, for extra shutdown hooks, diagnostics
    /// or (with the `test-util` feature) injection.
    pub fn manager(&self) -> &SignalManager {
        &self.manager
    }
}

impl Drop for GuardSignals {
    fn drop(&mut self) {
        // Release the hook first so the callback worker is not left blocked,
        // then stop. Dropping `manager` afterwards joins the dispatch thread,
        // which ends on the stop event whether or not a signal arrived.
        self.shared.finish();
        self.manager.stop();
    }
}

impl fmt::Debug for GuardSignals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardSignals")
            .field("should_stop", &self.should_stop())
            .field("manager", &self.manager)
            .finish()
    }
}

fn map_manager_error(op: &str, e: ManagerError) -> SysprimsError {
    match e {
        ManagerError::AlreadyActive => SysprimsError::internal(
            "guard signals: another signal manager is already active in this process; \
             only one GuardSignals (or GuardRunner) can run at a time",
        ),
        other => SysprimsError::internal(format!("guard signals {op}: {other}")),
    }
}
