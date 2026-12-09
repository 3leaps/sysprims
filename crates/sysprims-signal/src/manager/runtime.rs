// SPDX-License-Identifier: MIT OR Apache-2.0
// Portions ported from rsfulmen v0.3.1 (commit 82c17447975e3e1e7a5bc0aafb11b026575b3e3c),
// Copyright 3 Leaps, LLC, originally MIT; relicensed to MIT OR Apache-2.0.

//! Signal manager runtime (contract section 3).
//!
//! A [`SignalManager`] runs the pure reducer on a **dispatch** thread that
//! owns the reducer state and the OS backend, and runs handlers and shutdown
//! hooks on a separate **callback worker**. A slow handler or a blocked hook
//! therefore never delays a grace deadline or the second-`int` decision.
//!
//! Ported from rsfulmen: the [`Registration`] guard, the LIFO shutdown hook
//! chain in which each hook runs once, and per-callback panic isolation.

use std::collections::VecDeque;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::policy::MAX_NOW_MS;
use super::policy::{reduce, Effect, Event, ForceExitReason, Phase, Policy, ReduceError, State};

#[cfg(unix)]
use super::unix as sys;
#[cfg(windows)]
use super::windows as sys;

// ---------------------------------------------------------------------------
// Process ownership
// ---------------------------------------------------------------------------

/// Process-wide ownership flag: at most one active manager per process
/// (contract section 3). Set before the first OS registration and cleared
/// only after every registration has been released.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Claim process ownership, or fail with [`ManagerError::AlreadyActive`].
pub(super) fn acquire_active() -> Result<(), ManagerError> {
    ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map(|_| ())
        .map_err(|_| ManagerError::AlreadyActive)
}

/// Give up process ownership. Called by a backend exactly once, last.
pub(super) fn release_active() {
    ACTIVE.store(false, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Signal manager errors.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManagerError {
    /// Another manager in this process is active (contract section 3).
    #[error("another signal manager is already active in this process")]
    AlreadyActive,
    /// The manager was stopped; a stopped manager is never restarted.
    #[error("the signal manager was stopped and cannot be started")]
    Stopped,
    /// The manager was already started.
    #[error("the signal manager was already started")]
    AlreadyStarted,
    /// The signal is not in the policy's subscriptions.
    #[error("signal {signal:?} is not in the policy's subscriptions")]
    NotSubscribed {
        /// The id as supplied.
        signal: String,
    },
    /// The signal cannot be received on this platform (contract section 1).
    #[error("signal {signal} cannot be received on this platform")]
    UnsupportedSignal {
        /// The catalog id.
        signal: &'static str,
    },
    /// Another handler already owns the signal (contract section 3.1). The
    /// start rolled back every registration it made.
    #[error("signal {signal} already has a handler installed by other code")]
    ForeignHandler {
        /// The catalog id.
        signal: &'static str,
    },
    /// An OS call failed.
    #[error("{op} failed (os error {errno})")]
    Os {
        /// The failing operation.
        op: &'static str,
        /// The OS error number.
        errno: i32,
    },
}

impl ManagerError {
    /// A stable snake_case code for the error kind.
    pub const fn code(&self) -> &'static str {
        match self {
            ManagerError::AlreadyActive => "already_active",
            ManagerError::Stopped => "stopped",
            ManagerError::AlreadyStarted => "already_started",
            ManagerError::NotSubscribed { .. } => "not_subscribed",
            ManagerError::UnsupportedSignal { .. } => "unsupported_signal",
            ManagerError::ForeignHandler { .. } => "foreign_handler",
            ManagerError::Os { .. } => "os",
        }
    }

    pub(super) fn last_os(op: &'static str) -> ManagerError {
        ManagerError::Os {
            op,
            errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        }
    }
}

/// A typed runtime diagnostic. Diagnostics never carry panic payload text.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    /// A handler for `signal` panicked. Later handlers still ran.
    HandlerPanicked {
        /// The catalog id.
        signal: &'static str,
    },
    /// A shutdown hook panicked. Later hooks still ran.
    HookPanicked,
    /// The reducer requested a force exit. Without an exit adapter this is
    /// the only effect: the core never exits the process.
    ForceExitRequested {
        /// Exit code.
        code: i32,
        /// Why.
        reason: ForceExitReason,
    },
    /// A [`ExitAdapter::Custom`] adapter panicked.
    ExitAdapterPanicked {
        /// The exit code it was called with.
        code: i32,
    },
    /// The reducer refused an event. The state is unchanged.
    ReduceFailed {
        /// The reducer error.
        error: ReduceError,
    },
}

impl Diagnostic {
    /// A stable snake_case code for the diagnostic kind.
    pub const fn code(&self) -> &'static str {
        match self {
            Diagnostic::HandlerPanicked { .. } => "handler_panicked",
            Diagnostic::HookPanicked => "hook_panicked",
            Diagnostic::ForceExitRequested { .. } => "force_exit_requested",
            Diagnostic::ExitAdapterPanicked { .. } => "exit_adapter_panicked",
            Diagnostic::ReduceFailed { .. } => "reduce_failed",
        }
    }
}

/// How the application acts on `force_exit_requested` (contract section 3).
///
/// The adapter runs on the dispatch thread. It runs no destructors or other
/// cleanup; shutdown hooks are the place for cleanup.
pub enum ExitAdapter {
    /// Call [`std::process::exit`] with the code.
    Process,
    /// Call a custom function with the code.
    Custom(Box<dyn Fn(i32) + Send + Sync>),
}

impl ExitAdapter {
    fn invoke(&self, code: i32) {
        match self {
            ExitAdapter::Process => std::process::exit(code),
            ExitAdapter::Custom(f) => f(code),
        }
    }
}

impl fmt::Debug for ExitAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExitAdapter::Process => f.write_str("ExitAdapter::Process"),
            ExitAdapter::Custom(_) => f.write_str("ExitAdapter::Custom(..)"),
        }
    }
}

/// What [`SignalManager::start`] registered (contract section 3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    /// Subscribed ids whose OS handler is installed, in catalog order.
    pub registered: Vec<&'static str>,
    /// Subscribed ids left alone because they were ignored (`SIG_IGN`) at
    /// start, in catalog order. Always empty on Windows.
    pub skipped_ignored: Vec<&'static str>,
}

impl Readiness {
    pub(super) fn new(registered: Vec<&'static str>, skipped_ignored: Vec<&'static str>) -> Self {
        Readiness {
            registered,
            skipped_ignored,
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

type HandlerFn = dyn Fn(&'static str) + Send + Sync;
type HookFn = Box<dyn FnOnce() + Send>;
type DiagnosticFn = dyn Fn(Diagnostic) + Send + Sync;

struct HandlerEntry {
    id: u64,
    signal: &'static str,
    f: Arc<HandlerFn>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Idle,
    Starting,
    Running,
    Stopped,
}

struct LifeState {
    life: Life,
    stop_requested: bool,
}

/// Events for the dispatch thread that do not come from the OS.
enum Control {
    Stop,
    ShutdownComplete,
    #[cfg(feature = "test-util")]
    Signal(String),
}

/// Work for the callback worker.
enum Job {
    Deliver(&'static str),
    Shutdown,
}

struct Shared {
    policy: Policy,
    life: Mutex<LifeState>,
    life_cv: Condvar,
    controls: Mutex<VecDeque<Control>>,
    waker: Mutex<Option<sys::Waker>>,
    handlers: Mutex<Vec<HandlerEntry>>,
    next_handler_id: AtomicU64,
    hooks: Mutex<Vec<HookFn>>,
    diagnostics: Mutex<Vec<Arc<DiagnosticFn>>>,
    exit_adapter: Mutex<Option<Arc<ExitAdapter>>>,
}

/// Lock, recovering from poisoning. No lock is held while user code runs, so
/// poisoning can only come from a bug in this module; the data stays valid.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drop a panic payload without letting a panicking `Drop` escape.
fn discard_payload(payload: Box<dyn std::any::Any + Send>) {
    let _ = catch_unwind(AssertUnwindSafe(move || drop(payload)));
}

impl Shared {
    /// Lock order everywhere: `life`, then `controls`, then `waker`.
    fn request_stop(&self) {
        let mut st = lock(&self.life);
        st.stop_requested = true;
        match st.life {
            Life::Idle => {
                st.life = Life::Stopped;
                self.life_cv.notify_all();
            }
            Life::Starting | Life::Running => self.enqueue(Control::Stop),
            Life::Stopped => {}
        }
    }

    /// Queue a control event and wake the backend. Never blocks on the
    /// dispatch thread.
    fn enqueue(&self, control: Control) {
        lock(&self.controls).push_back(control);
        if let Some(waker) = lock(&self.waker).as_ref() {
            waker.wake();
        }
    }

    fn take_controls(&self) -> VecDeque<Control> {
        std::mem::take(&mut *lock(&self.controls))
    }

    fn report(&self, diagnostic: Diagnostic) {
        let sinks: Vec<Arc<DiagnosticFn>> = lock(&self.diagnostics).clone();
        for sink in sinks {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| sink(diagnostic))) {
                discard_payload(payload);
            }
        }
    }

    /// Run the handlers for `signal` in registration order, isolating
    /// panics.
    fn run_handlers(&self, signal: &'static str) {
        let handlers: Vec<Arc<HandlerFn>> = lock(&self.handlers)
            .iter()
            .filter(|e| e.signal == signal)
            .map(|e| Arc::clone(&e.f))
            .collect();
        for handler in handlers {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| handler(signal))) {
                discard_payload(payload);
                self.report(Diagnostic::HandlerPanicked { signal });
            }
        }
    }

    /// Run the shutdown hooks once, last registered first, isolating panics,
    /// then report completion to the dispatch thread.
    fn run_shutdown_chain(&self) {
        let hooks = std::mem::take(&mut *lock(&self.hooks));
        for hook in hooks.into_iter().rev() {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(hook)) {
                discard_payload(payload);
                self.report(Diagnostic::HookPanicked);
            }
        }
        self.enqueue(Control::ShutdownComplete);
    }
}

// ---------------------------------------------------------------------------
// Registration and stop handle
// ---------------------------------------------------------------------------

/// Guard for a handler registered with [`SignalManager::handle`]. Dropping
/// it, or calling [`Registration::unregister`], removes the handler.
#[must_use = "dropping a Registration unregisters its handler"]
pub struct Registration {
    shared: Weak<Shared>,
    id: u64,
}

impl Registration {
    /// Remove the handler now.
    pub fn unregister(self) {
        // Drop does the work.
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.upgrade() {
            lock(&shared.handlers).retain(|e| e.id != self.id);
        }
    }
}

impl fmt::Debug for Registration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registration")
            .field("id", &self.id)
            .finish()
    }
}

/// A cloneable handle that can only stop its manager. Safe to call from any
/// thread, including from a handler or hook.
#[derive(Clone)]
pub struct StopHandle {
    shared: Arc<Shared>,
}

impl StopHandle {
    /// Same as [`SignalManager::stop`].
    pub fn stop(&self) {
        self.shared.request_stop();
    }
}

impl fmt::Debug for StopHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StopHandle")
    }
}

// ---------------------------------------------------------------------------
// SignalManager
// ---------------------------------------------------------------------------

/// The signal manager (contract section 3).
///
/// Construction is inert: nothing is registered until [`start`]. At most one
/// manager per process is active at a time. A stopped manager is never
/// restarted; create a new instance instead.
///
/// Dropping the manager stops it and joins the dispatch thread, unless the
/// drop runs on the dispatch thread itself. Drop never waits for the
/// callback worker: a callback that is already running can outlive the
/// manager.
///
/// [`start`]: SignalManager::start
pub struct SignalManager {
    shared: Arc<Shared>,
    dispatch: Mutex<Option<JoinHandle<()>>>,
}

impl SignalManager {
    /// Create an inert manager for `policy`.
    pub fn new(policy: Policy) -> SignalManager {
        SignalManager {
            shared: Arc::new(Shared {
                policy,
                life: Mutex::new(LifeState {
                    life: Life::Idle,
                    stop_requested: false,
                }),
                life_cv: Condvar::new(),
                controls: Mutex::new(VecDeque::new()),
                waker: Mutex::new(None),
                handlers: Mutex::new(Vec::new()),
                next_handler_id: AtomicU64::new(1),
                hooks: Mutex::new(Vec::new()),
                diagnostics: Mutex::new(Vec::new()),
                exit_adapter: Mutex::new(None),
            }),
            dispatch: Mutex::new(None),
        }
    }

    /// The manager's policy.
    pub fn policy(&self) -> &Policy {
        &self.shared.policy
    }

    /// Register a handler for a subscribed signal. Handlers for one signal
    /// run in registration order on the callback worker. A panicking handler
    /// is reported as [`Diagnostic::HandlerPanicked`] and later handlers
    /// still run.
    ///
    /// Errors: [`ManagerError::NotSubscribed`] when the policy does not
    /// subscribe `signal`; [`ManagerError::UnsupportedSignal`] when this
    /// platform cannot receive it (on Windows, anything outside `int`,
    /// `quit` and `term`).
    pub fn handle(
        &self,
        signal: &str,
        f: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> Result<Registration, ManagerError> {
        let Some(signal) = self.shared.policy.subscribed(signal) else {
            return Err(ManagerError::NotSubscribed {
                signal: signal.to_owned(),
            });
        };
        if !sys::receivable(signal) {
            return Err(ManagerError::UnsupportedSignal { signal });
        }
        let id = self.shared.next_handler_id.fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.handlers).push(HandlerEntry {
            id,
            signal,
            f: Arc::new(f),
        });
        Ok(Registration {
            shared: Arc::downgrade(&self.shared),
            id,
        })
    }

    /// Register a shutdown hook. Hooks run once, last registered first, on
    /// the callback worker after `shutdown_requested`. When the chain
    /// finishes the manager completes its shutdown; with no hooks,
    /// completion is immediate. A panicking hook is reported as
    /// [`Diagnostic::HookPanicked`] and later hooks still run. Hooks
    /// registered after the chain started do not run.
    pub fn on_shutdown(&self, hook: impl FnOnce() + Send + 'static) {
        lock(&self.shared.hooks).push(Box::new(hook));
    }

    /// Register a diagnostic sink. Sinks run on the thread that produced the
    /// diagnostic (the callback worker or the dispatch thread); a panicking
    /// sink is ignored.
    pub fn on_diagnostic(&self, f: impl Fn(Diagnostic) + Send + Sync + 'static) {
        lock(&self.shared.diagnostics).push(Arc::new(f));
    }

    /// Install the exit adapter. Without one (the default) a force exit is
    /// only reported through [`Diagnostic::ForceExitRequested`].
    pub fn set_exit_adapter(&self, adapter: ExitAdapter) {
        *lock(&self.shared.exit_adapter) = Some(Arc::new(adapter));
    }

    /// Register the OS handlers and start the dispatch thread and callback
    /// worker. Returns only after the backend is ready. On failure every
    /// registration made is rolled back.
    ///
    /// Errors: [`ManagerError::Stopped`] after [`stop`](Self::stop);
    /// [`ManagerError::AlreadyStarted`]; [`ManagerError::AlreadyActive`]
    /// while another manager is active; [`ManagerError::UnsupportedSignal`];
    /// [`ManagerError::ForeignHandler`] (Unix); [`ManagerError::Os`].
    pub fn start(&self) -> Result<Readiness, ManagerError> {
        {
            let mut st = lock(&self.shared.life);
            if st.stop_requested || st.life == Life::Stopped {
                return Err(ManagerError::Stopped);
            }
            if st.life != Life::Idle {
                return Err(ManagerError::AlreadyStarted);
            }
            st.life = Life::Starting;
        }
        let result = self.start_threads();
        let mut st = lock(&self.shared.life);
        match &result {
            Ok(_) => {
                if st.life == Life::Starting {
                    st.life = Life::Running;
                }
            }
            Err(_) => {
                if st.stop_requested {
                    st.life = Life::Stopped;
                    self.shared.life_cv.notify_all();
                } else {
                    // Nothing queued during the failed start may leak into a
                    // later one.
                    st.life = Life::Idle;
                    lock(&self.shared.controls).clear();
                }
            }
        }
        result
    }

    fn start_threads(&self) -> Result<Readiness, ManagerError> {
        let (backend, waker, readiness) = sys::Backend::start(self.shared.policy.subscriptions())?;
        let epoch = Instant::now();
        *lock(&self.shared.waker) = Some(waker);

        let (jobs_tx, jobs_rx) = mpsc::channel();
        let worker_shared = Arc::clone(&self.shared);
        thread::Builder::new()
            .name("sysprims-signal-callbacks".to_owned())
            .spawn(move || callback_worker(&worker_shared, &jobs_rx))
            .map_err(|e| ManagerError::Os {
                op: "spawn callback worker",
                errno: e.raw_os_error().unwrap_or(0),
            })?;
        // On a failed spawn below, the closure is dropped: the backend
        // releases, and the closed job channel ends the worker.

        let dispatcher = Dispatcher {
            shared: Arc::clone(&self.shared),
            jobs: jobs_tx,
            state: State::new(),
            epoch,
        };
        let handle = thread::Builder::new()
            .name("sysprims-signal-dispatch".to_owned())
            .spawn(move || dispatcher.run(backend))
            .map_err(|e| ManagerError::Os {
                op: "spawn dispatch thread",
                errno: e.raw_os_error().unwrap_or(0),
            })?;
        *lock(&self.dispatch) = Some(handle);
        Ok(readiness)
    }

    /// Request a stop. Never blocks: it enqueues a `stop` event and wakes the
    /// backend. Sticky before [`start`](Self::start) (a later start returns
    /// [`ManagerError::Stopped`]) and idempotent afterwards.
    pub fn stop(&self) {
        self.shared.request_stop();
    }

    /// A cloneable handle that can only stop this manager.
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Block until the listener stopped and every registration was
    /// released. Blocks indefinitely on a manager that is neither started
    /// nor stopped. It does not wait for the callback worker: a handler or
    /// hook that is still running, or a delivery dispatched before the
    /// listener stopped, can run after `wait` returns.
    ///
    /// Do not call it from a signal handler or a shutdown hook. Both run on
    /// the callback worker, which must finish the hook chain before the
    /// manager can stop, so `wait` there blocks until a stop or a grace
    /// deadline ends the listener, or forever. Call [`stop`](Self::stop) or
    /// use a [`StopHandle`] from a callback instead.
    pub fn wait(&self) {
        let mut st = lock(&self.shared.life);
        while st.life != Life::Stopped {
            st = self
                .shared
                .life_cv
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Whether the listener stopped (or [`stop`](Self::stop) was called
    /// before [`start`](Self::start)).
    pub fn is_stopped(&self) -> bool {
        lock(&self.shared.life).life == Life::Stopped
    }

    /// Test-only: feed a signal id through the same dispatch path as an OS
    /// delivery. Ignored unless the manager is started. Production code must
    /// never call this.
    #[cfg(feature = "test-util")]
    pub fn inject(&self, signal: &str) {
        let st = lock(&self.shared.life);
        if matches!(st.life, Life::Starting | Life::Running) {
            self.shared.enqueue(Control::Signal(signal.to_owned()));
        }
    }
}

impl Drop for SignalManager {
    fn drop(&mut self) {
        self.shared.request_stop();
        let handle = self
            .dispatch
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl fmt::Debug for SignalManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalManager")
            .field("policy", &self.shared.policy)
            .field("life", &lock(&self.shared.life).life)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

fn callback_worker(shared: &Shared, jobs: &mpsc::Receiver<Job>) {
    while let Ok(job) = jobs.recv() {
        match job {
            Job::Deliver(signal) => shared.run_handlers(signal),
            Job::Shutdown => shared.run_shutdown_chain(),
        }
    }
}

/// Marks the manager stopped when dropped, so `wait()` returns even if the
/// dispatch thread unwinds.
struct MarkStopped(Arc<Shared>);

impl Drop for MarkStopped {
    fn drop(&mut self) {
        let mut st = lock(&self.0.life);
        st.life = Life::Stopped;
        st.stop_requested = true;
        self.0.life_cv.notify_all();
    }
}

struct Dispatcher {
    shared: Arc<Shared>,
    jobs: mpsc::Sender<Job>,
    state: State,
    epoch: Instant,
}

impl Dispatcher {
    fn run(mut self, backend: sys::Backend) {
        let _mark = MarkStopped(Arc::clone(&self.shared));
        // Declared after `_mark`, so an unwinding thread releases the backend
        // before it marks the manager stopped.
        let mut backend = backend;
        let mut received = Vec::new();
        'run: loop {
            for control in self.shared.take_controls() {
                let now_ms = self.now_ms();
                let event = match &control {
                    Control::Stop => Event::Stop { now_ms },
                    Control::ShutdownComplete => Event::ShutdownComplete { now_ms },
                    #[cfg(feature = "test-util")]
                    Control::Signal(id) => Event::Signal { id, now_ms },
                };
                if self.apply(event) {
                    break 'run;
                }
            }
            if self.deadline().is_some()
                && self.apply(Event::Tick {
                    now_ms: self.now_ms(),
                })
            {
                break 'run;
            }
            let timeout = self
                .deadline()
                .map(|d| Duration::from_millis(d.saturating_sub(self.now_ms())));
            received.clear();
            backend.wait(timeout, &mut received);
            for &id in &received {
                let now_ms = self.now_ms();
                if self.apply(Event::Signal { id, now_ms }) {
                    break 'run;
                }
            }
        }
        // listener_stopped: release registrations and process ownership,
        // then let wait() return (via `_mark`).
        backend.release();
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .min(MAX_NOW_MS)
    }

    fn deadline(&self) -> Option<u64> {
        match self.state.phase() {
            Phase::ShuttingDown {
                deadline_ms: Some(d),
                ..
            } => Some(d),
            _ => None,
        }
    }

    /// Apply one event and carry out its effects. Returns `true` when the
    /// listener stopped.
    fn apply(&mut self, event: Event<'_>) -> bool {
        let is_stop = matches!(event, Event::Stop { .. });
        let effects = match reduce(&mut self.state, event, &self.shared.policy) {
            Ok(effects) => effects,
            Err(error) => {
                self.shared.report(Diagnostic::ReduceFailed { error });
                // A stop must always release, even if the reducer refused it.
                return is_stop;
            }
        };
        let mut stopped = false;
        for effect in effects {
            match effect {
                Effect::Deliver { signal } => {
                    let _ = self.jobs.send(Job::Deliver(signal));
                }
                Effect::ShutdownRequested { .. } => {
                    let _ = self.jobs.send(Job::Shutdown);
                }
                // The reload hook chain is not part of this runtime; `hup`
                // handlers already ran through `Deliver`.
                Effect::ReloadRequested => {}
                Effect::ForceExitRequested { code, reason } => self.force_exit(code, reason),
                Effect::ListenerStopped => stopped = true,
            }
        }
        stopped
    }

    fn force_exit(&self, code: i32, reason: ForceExitReason) {
        self.shared
            .report(Diagnostic::ForceExitRequested { code, reason });
        let adapter = lock(&self.shared.exit_adapter).clone();
        if let Some(adapter) = adapter {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| adapter.invoke(code))) {
                discard_payload(payload);
                self.shared.report(Diagnostic::ExitAdapterPanicked { code });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod static_tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_clone<T: Clone>() {}

    #[test]
    fn public_types_are_send_sync() {
        assert_send_sync::<SignalManager>();
        assert_send_sync::<StopHandle>();
        assert_send_sync::<Registration>();
        assert_send_sync::<ExitAdapter>();
        assert_clone::<StopHandle>();
    }

    #[test]
    fn construction_is_inert() {
        let m = SignalManager::new(Policy::default());
        assert!(!m.is_stopped());
        drop(m);
    }

    #[test]
    fn handle_rejects_unsubscribed() {
        let m = SignalManager::new(Policy::default());
        let err = m.handle("hup", |_| {}).unwrap_err();
        assert_eq!(
            err,
            ManagerError::NotSubscribed {
                signal: "hup".to_owned()
            }
        );
        assert_eq!(err.code(), "not_subscribed");
        let err = m.handle("nope", |_| {}).unwrap_err();
        assert_eq!(err.code(), "not_subscribed");
    }

    #[cfg(windows)]
    #[test]
    fn handle_rejects_unsupported_on_windows() {
        let p = Policy::new(&["int", "usr1"], None, Default::default()).unwrap();
        let m = SignalManager::new(p);
        assert_eq!(
            m.handle("usr1", |_| {}).unwrap_err(),
            ManagerError::UnsupportedSignal { signal: "usr1" }
        );
        assert!(m.handle("int", |_| {}).is_ok());
    }

    #[test]
    fn stop_before_start_is_sticky() {
        let m = SignalManager::new(Policy::default());
        m.stop();
        assert!(m.is_stopped());
        assert_eq!(m.start(), Err(ManagerError::Stopped));
        m.wait();
        m.stop();
        m.stop_handle().stop();
        assert_eq!(m.start(), Err(ManagerError::Stopped));
    }
}

/// Runtime tests through the real backend and `inject`. Each test holds
/// `SERIAL` because the process allows one active manager at a time.
#[cfg(all(test, feature = "test-util"))]
mod tests {
    use super::*;
    use crate::manager::{DoubleTap, GraceMs};

    static SERIAL: Mutex<()> = Mutex::new(());
    const WAIT: Duration = Duration::from_secs(10);

    /// A subscribed signal that does not request shutdown and that this
    /// platform can receive: Windows receives only `int`, `quit` and `term`.
    const EV: &str = if cfg!(windows) { "quit" } else { "usr1" };

    fn serial() -> MutexGuard<'static, ()> {
        lock(&SERIAL)
    }

    fn policy(subs: &[&str]) -> Policy {
        Policy::new(subs, None, GraceMs::default()).unwrap()
    }

    type Log = Arc<Mutex<Vec<String>>>;

    fn log() -> Log {
        Arc::new(Mutex::new(Vec::new()))
    }

    fn push(log: &Log, s: impl Into<String>) {
        lock(log).push(s.into());
    }

    fn entries(log: &Log) -> Vec<String> {
        lock(log).clone()
    }

    fn diagnostics(m: &SignalManager) -> Arc<Mutex<Vec<Diagnostic>>> {
        let d = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&d);
        m.on_diagnostic(move |x| lock(&sink).push(x));
        d
    }

    #[test]
    fn deliver_runs_handlers_in_registration_order() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term", EV]));
        let l = log();
        let (done_tx, done_rx) = mpsc::channel();
        let mut regs = Vec::new();
        for name in ["a", "b", "c"] {
            let l = Arc::clone(&l);
            regs.push(
                m.handle(EV, move |s| push(&l, format!("{name}:{s}")))
                    .unwrap(),
            );
        }
        let l2 = Arc::clone(&l);
        regs.push(
            m.handle("int", move |s| push(&l2, format!("x:{s}")))
                .unwrap(),
        );
        let done = Mutex::new(done_tx);
        regs.push(
            m.handle(EV, move |_| {
                let _ = lock(&done).send(());
            })
            .unwrap(),
        );
        m.start().unwrap();
        m.inject(EV);
        done_rx.recv_timeout(WAIT).unwrap();
        assert_eq!(
            entries(&l),
            [format!("a:{EV}"), format!("b:{EV}"), format!("c:{EV}")]
        );
        // An unsubscribed id is ignored by the reducer.
        m.inject("hup");
        m.stop();
        m.wait();
        assert!(m.is_stopped());
        assert_eq!(
            entries(&l),
            [format!("a:{EV}"), format!("b:{EV}"), format!("c:{EV}")]
        );
    }

    #[test]
    fn registration_drop_and_unregister_remove_handlers() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term", EV]));
        let l = log();
        let l1 = Arc::clone(&l);
        let r1 = m.handle(EV, move |_| push(&l1, "dropped")).unwrap();
        let l2 = Arc::clone(&l);
        let r2 = m.handle(EV, move |_| push(&l2, "unregistered")).unwrap();
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let _r3 = m
            .handle(EV, move |_| {
                let _ = lock(&tx).send(());
            })
            .unwrap();
        drop(r1);
        r2.unregister();
        m.start().unwrap();
        m.inject(EV);
        rx.recv_timeout(WAIT).unwrap();
        assert!(entries(&l).is_empty());
    }

    #[test]
    fn shutdown_hooks_run_lifo_once() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term"]));
        let l = log();
        for i in 1..=3 {
            let l = Arc::clone(&l);
            m.on_shutdown(move || push(&l, format!("hook{i}")));
        }
        // Registered last, so it runs first: it holds the chain open until
        // the later signals have been dispatched.
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        m.on_shutdown(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(WAIT);
        });
        let l2 = Arc::clone(&l);
        let (handled_tx, handled_rx) = mpsc::channel();
        let handled_tx = Mutex::new(handled_tx);
        let _r = m
            .handle("term", move |s| {
                push(&l2, format!("handler:{s}"));
                let _ = lock(&handled_tx).send(());
            })
            .unwrap();
        m.start().unwrap();
        m.inject("term");
        started_rx.recv_timeout(WAIT).unwrap();
        // Shutdown is never requested twice: a second term is only delivered
        // (row 13) and int requests nothing new.
        m.inject("term");
        m.inject("int");
        release_tx.send(()).unwrap();
        m.wait();
        // wait() does not wait for the callback worker, so the delivery
        // queued behind the chain can still be running here.
        for _ in 0..2 {
            handled_rx.recv_timeout(WAIT).unwrap();
        }
        assert_eq!(
            entries(&l),
            ["handler:term", "hook3", "hook2", "hook1", "handler:term"],
            "hooks run once, LIFO; later deliveries queue behind the chain"
        );
    }

    #[test]
    fn no_hooks_completes_immediately() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term"]));
        m.start().unwrap();
        m.inject("int");
        m.wait();
        assert!(m.is_stopped());
    }

    #[test]
    fn panics_are_isolated_and_reported() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term", EV]));
        let d = diagnostics(&m);
        let l = log();
        let _r1 = m
            .handle(EV, |_| panic!("handler boom with secret text"))
            .unwrap();
        let l1 = Arc::clone(&l);
        let _r2 = m.handle(EV, move |_| push(&l1, "after-handler")).unwrap();
        let l2 = Arc::clone(&l);
        m.on_shutdown(move || push(&l2, "after-hook"));
        m.on_shutdown(|| panic!("hook boom"));
        m.start().unwrap();
        m.inject(EV);
        m.inject("term");
        m.wait();
        assert_eq!(entries(&l), ["after-handler", "after-hook"]);
        assert_eq!(
            *lock(&d),
            [
                Diagnostic::HandlerPanicked { signal: EV },
                Diagnostic::HookPanicked
            ]
        );
    }

    #[test]
    fn repeated_stop_and_stop_handle() {
        let _g = serial();
        let m = SignalManager::new(Policy::default());
        let h = m.stop_handle();
        m.start().unwrap();
        m.stop();
        h.stop();
        h.clone().stop();
        m.wait();
        m.stop();
        assert!(m.is_stopped());
        assert_eq!(m.start(), Err(ManagerError::Stopped));
    }

    #[test]
    fn second_start_fails() {
        let _g = serial();
        let m = SignalManager::new(Policy::default());
        m.start().unwrap();
        assert_eq!(m.start(), Err(ManagerError::AlreadyStarted));
        m.stop();
        m.wait();
        assert_eq!(m.start(), Err(ManagerError::Stopped));
    }

    #[test]
    fn already_active_then_released() {
        let _g = serial();
        let m1 = SignalManager::new(Policy::default());
        let m2 = SignalManager::new(Policy::default());
        m1.start().unwrap();
        assert_eq!(m2.start(), Err(ManagerError::AlreadyActive));
        assert_eq!(ManagerError::AlreadyActive.code(), "already_active");
        m1.stop();
        m1.wait();
        // A failed start leaves the manager startable.
        m2.start().unwrap();
        drop(m2);
        assert!(!ACTIVE.load(Ordering::SeqCst));
    }

    #[test]
    fn stop_handle_from_handler() {
        let _g = serial();
        let m = SignalManager::new(policy(&["int", "term", EV]));
        let h = m.stop_handle();
        let _r = m.handle(EV, move |_| h.stop()).unwrap();
        m.start().unwrap();
        m.inject(EV);
        m.wait();
        assert!(m.is_stopped());
    }

    #[test]
    fn drop_from_callback_worker_does_not_deadlock() {
        let _g = serial();
        let slot: Arc<Mutex<Option<SignalManager>>> = Arc::new(Mutex::new(None));
        let m = SignalManager::new(policy(&["int", "term", EV]));
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let slot2 = Arc::clone(&slot);
        let _r = m
            .handle(EV, move |_| {
                let taken = lock(&slot2).take();
                drop(taken);
                let _ = lock(&tx).send(());
            })
            .unwrap();
        m.start().unwrap();
        m.inject(EV);
        *lock(&slot) = Some(m);
        rx.recv_timeout(WAIT)
            .expect("drop inside a handler returned");
        assert!(lock(&slot).is_none());
        assert!(!ACTIVE.load(Ordering::SeqCst));
    }

    #[test]
    fn drop_from_dispatch_thread_does_not_deadlock() {
        let _g = serial();
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: None,
                term: Some(0),
            },
        )
        .unwrap();
        let slot: Arc<Mutex<Option<SignalManager>>> = Arc::new(Mutex::new(None));
        let m = SignalManager::new(p);
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let slot2 = Arc::clone(&slot);
        // Diagnostics for a force exit run on the dispatch thread.
        m.on_diagnostic(move |d| {
            if let Diagnostic::ForceExitRequested { .. } = d {
                let taken = lock(&slot2).take();
                drop(taken);
                let _ = lock(&tx).send(());
            }
        });
        m.start().unwrap();
        *lock(&slot) = Some(m);
        lock(&slot).as_ref().unwrap().inject("term");
        rx.recv_timeout(WAIT)
            .expect("drop on the dispatch thread returned");
        // The dispatch thread still releases ownership after the drop.
        let deadline = Instant::now() + WAIT;
        while ACTIVE.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "ownership released");
            thread::yield_now();
        }
    }

    #[test]
    fn force_exit_without_adapter_is_reported_only() {
        let _g = serial();
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: None,
                term: Some(0),
            },
        )
        .unwrap();
        let m = SignalManager::new(p);
        let d = diagnostics(&m);
        m.start().unwrap();
        m.inject("term");
        m.wait();
        assert_eq!(
            *lock(&d),
            [Diagnostic::ForceExitRequested {
                code: 143,
                reason: ForceExitReason::ZeroGrace
            }]
        );
    }

    #[test]
    fn double_tap_during_blocked_hook_calls_custom_adapter() {
        let _g = serial();
        let p = Policy::new(
            &["int", "term"],
            Some(DoubleTap {
                window_ms: 10_000,
                exit_code: 42,
            }),
            GraceMs::default(),
        )
        .unwrap();
        let m = SignalManager::new(p);
        let d = diagnostics(&m);
        let codes = Arc::new(Mutex::new(Vec::new()));
        let codes2 = Arc::clone(&codes);
        m.set_exit_adapter(ExitAdapter::Custom(Box::new(move |c| {
            lock(&codes2).push(c);
        })));
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        m.on_shutdown(move || {
            let _ = started_tx.send(());
            let _ = release_rx.recv_timeout(WAIT);
        });
        m.start().unwrap();
        m.inject("int");
        started_rx.recv_timeout(WAIT).unwrap();
        m.inject("int");
        m.wait();
        assert_eq!(*lock(&codes), [42]);
        assert_eq!(
            *lock(&d),
            [Diagnostic::ForceExitRequested {
                code: 42,
                reason: ForceExitReason::DoubleTap
            }]
        );
        let _ = release_tx.send(());
    }

    #[test]
    fn grace_expiry_fires_from_tick_while_hook_blocks() {
        let _g = serial();
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: None,
                term: Some(50),
            },
        )
        .unwrap();
        let m = SignalManager::new(p);
        let d = diagnostics(&m);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        m.on_shutdown(move || {
            let _ = release_rx.recv_timeout(WAIT);
        });
        m.start().unwrap();
        let t0 = Instant::now();
        m.inject("term");
        m.wait();
        assert!(t0.elapsed() >= Duration::from_millis(50));
        assert_eq!(
            *lock(&d),
            [Diagnostic::ForceExitRequested {
                code: 143,
                reason: ForceExitReason::GraceExpired
            }]
        );
        let _ = release_tx.send(());
    }

    #[test]
    fn panicking_exit_adapter_is_reported_and_still_stops() {
        let _g = serial();
        let p = Policy::new(
            &["int", "term"],
            None,
            GraceMs {
                int: Some(0),
                term: None,
            },
        )
        .unwrap();
        let m = SignalManager::new(p);
        let d = diagnostics(&m);
        m.set_exit_adapter(ExitAdapter::Custom(Box::new(|_| panic!("adapter boom"))));
        m.start().unwrap();
        m.inject("int");
        m.wait();
        assert_eq!(
            *lock(&d),
            [
                Diagnostic::ForceExitRequested {
                    code: 130,
                    reason: ForceExitReason::ZeroGrace
                },
                Diagnostic::ExitAdapterPanicked { code: 130 }
            ]
        );
    }
}
