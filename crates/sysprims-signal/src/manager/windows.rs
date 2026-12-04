//! Native Windows backend for the signal manager (contract section 3.2).
//!
//! One `SetConsoleCtrlHandler` routine records **subscribed** console
//! events (`CTRL_C_EVENT` = `int`, `CTRL_BREAK_EVENT` = `quit`,
//! `CTRL_CLOSE_EVENT` = `term`, from the catalog's `fulmen-v1` mapping) and
//! returns `TRUE`. Every other event, including logoff and shutdown, returns
//! `FALSE` so the next handler or the default runs. Release removes the
//! routine.
//!
//! The OS runs the routine on its own thread, outside any signal context, so
//! it may lock and wait.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use sysprims_catalog::{self as catalog, WindowsMapping};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{FALSE, TRUE};
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};

use super::runtime::{acquire_active, release_active, ManagerError, Readiness};

/// Upper bound on how long a subscribed `CTRL_CLOSE_EVENT` holds the routine
/// while waiting for the manager to stop. The OS normally ends the process
/// sooner (about 5 s), which can cut shutdown hooks short.
const CLOSE_WAIT: Duration = Duration::from_secs(10);

/// The active console state, read by the handler routine. Set before the
/// routine is registered and cleared after it is removed.
static CONSOLE: Mutex<Option<Arc<Console>>> = Mutex::new(None);

/// Whether `console_routine` is in the console handler chain. Changed only
/// while holding process ownership. A failed removal leaves it `true`: the
/// routine stays registered but returns `FALSE` for every event while
/// `CONSOLE` is `None`, and the next start reuses that registration instead
/// of adding a second one.
static REGISTERED: AtomicBool = AtomicBool::new(false);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The console control event a catalog signal maps to, if it is one of the
/// three receivable events.
fn console_event(id: &str) -> Option<u32> {
    match catalog::signal_by_id(id)?.windows_mapping? {
        WindowsMapping::ConsoleEvent { event_code, .. }
            if matches!(
                event_code,
                CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT
            ) =>
        {
            Some(event_code)
        }
        _ => None,
    }
}

/// Whether Windows can receive the catalog signal: only `int`, `quit` and
/// `term` (contract section 1).
pub(super) fn receivable(id: &str) -> bool {
    console_event(id).is_some()
}

struct Inbox {
    events: VecDeque<&'static str>,
    woken: bool,
}

struct Console {
    /// `(console event, catalog id)` for every subscription.
    table: Vec<(u32, &'static str)>,
    inbox: Mutex<Inbox>,
    inbox_cv: Condvar,
    /// Manual-reset "manager stopped" latch.
    stopped: Mutex<bool>,
    stopped_cv: Condvar,
}

impl Console {
    fn record(&self, id: &'static str) {
        lock(&self.inbox).events.push_back(id);
        self.inbox_cv.notify_all();
    }

    fn wake(&self) {
        lock(&self.inbox).woken = true;
        self.inbox_cv.notify_all();
    }

    fn set_stopped(&self) {
        *lock(&self.stopped) = true;
        self.stopped_cv.notify_all();
    }

    fn wait_stopped(&self, bound: Duration) {
        let deadline = Instant::now().checked_add(bound);
        let mut stopped = lock(&self.stopped);
        while !*stopped {
            let Some(left) = deadline.and_then(|d| d.checked_duration_since(Instant::now())) else {
                return;
            };
            stopped = self
                .stopped_cv
                .wait_timeout(stopped, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// The console control handler routine.
///
/// Never panics: locks recover from poisoning and nothing else can fail.
unsafe extern "system" fn console_routine(ctrl_type: u32) -> BOOL {
    if matches!(ctrl_type, CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT) {
        return FALSE;
    }
    let Some(console) = lock(&CONSOLE).clone() else {
        return FALSE;
    };
    let Some(&(_, id)) = console.table.iter().find(|&&(ev, _)| ev == ctrl_type) else {
        return FALSE;
    };
    console.record(id);
    if ctrl_type == CTRL_CLOSE_EVENT {
        // The OS ends the process when this routine returns, so hold it
        // until the manager stopped (hooks ran) or the bound passes.
        console.wait_stopped(CLOSE_WAIT);
    }
    TRUE
}

/// Wakes the dispatch thread.
pub(super) struct Waker(Arc<Console>);

impl Waker {
    pub(super) fn wake(&self) {
        self.0.wake();
    }
}

pub(super) struct Backend {
    console: Arc<Console>,
    released: bool,
}

impl Backend {
    /// Claim process ownership and register the handler routine.
    pub(super) fn start(
        subscriptions: &[&'static str],
    ) -> Result<(Backend, Waker, Readiness), ManagerError> {
        let mut table = Vec::with_capacity(subscriptions.len());
        for &id in subscriptions {
            let ev = console_event(id).ok_or(ManagerError::UnsupportedSignal { signal: id })?;
            table.push((ev, id));
        }

        acquire_active()?;
        let console = Arc::new(Console {
            table,
            inbox: Mutex::new(Inbox {
                events: VecDeque::new(),
                woken: false,
            }),
            inbox_cv: Condvar::new(),
            stopped: Mutex::new(false),
            stopped_cv: Condvar::new(),
        });
        *lock(&CONSOLE) = Some(Arc::clone(&console));
        if !REGISTERED.load(Ordering::Acquire) {
            // SAFETY: `console_routine` is a `'static` routine with the
            // PHANDLER_ROUTINE signature; Add = TRUE appends it to the chain.
            let ok = unsafe { SetConsoleCtrlHandler(Some(console_routine), TRUE) };
            if ok == 0 {
                let err = ManagerError::last_os("SetConsoleCtrlHandler");
                *lock(&CONSOLE) = None;
                release_active();
                return Err(err);
            }
            REGISTERED.store(true, Ordering::Release);
        }
        let readiness = Readiness::new(subscriptions.to_vec(), Vec::new());
        let waker = Waker(Arc::clone(&console));
        Ok((
            Backend {
                console,
                released: false,
            },
            waker,
            readiness,
        ))
    }

    /// Block until an event arrives, the waker fires, or `timeout` passes.
    pub(super) fn wait(&mut self, timeout: Option<Duration>, out: &mut Vec<&'static str>) {
        // No deadline (or one too far to represent) waits until woken.
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        let mut inbox = lock(&self.console.inbox);
        while inbox.events.is_empty() && !inbox.woken {
            let cv = &self.console.inbox_cv;
            inbox = match deadline {
                None => cv.wait(inbox).unwrap_or_else(PoisonError::into_inner),
                Some(d) => {
                    let Some(left) = d.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    cv.wait_timeout(inbox, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
        inbox.woken = false;
        out.extend(inbox.events.drain(..));
    }

    /// Release a waiting close event, remove the routine, then give up
    /// process ownership. Idempotent.
    ///
    /// The close wait is released first: the console runtime may hold its
    /// handler lock while a routine runs, and `SetConsoleCtrlHandler` takes
    /// the same lock, so removing first could block until the close wait
    /// times out.
    ///
    /// If the removal fails, the routine stays registered (see
    /// [`REGISTERED`]); clearing `CONSOLE` makes it pass every event on.
    pub(super) fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.console.set_stopped();
        // SAFETY: removes the routine registered in `start`.
        if unsafe { SetConsoleCtrlHandler(Some(console_routine), FALSE) } != 0 {
            REGISTERED.store(false, Ordering::Release);
        }
        *lock(&CONSOLE) = None;
        release_active();
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.release();
    }
}
