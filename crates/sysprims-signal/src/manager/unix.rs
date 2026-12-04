//! Native Unix backend for the signal manager (contract section 3.1).
//!
//! The OS handler's only side effect is one `write` of the signal number to
//! a nonblocking self-pipe. The dispatch thread polls that pipe and a second
//! wake pipe, so a stop wakes it at once with no polling interval.
//!
//! Process-global state (the pipe's write fd and the subscribed-signal
//! table) lives in statics. It is written only while this process's manager
//! ownership flag is held, is fixed before the first `sigaction`, and stays
//! valid until every saved disposition has been restored.

use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use libc::c_int;
use sysprims_catalog::{self as catalog, Platform};

use super::runtime::{acquire_active, release_active, ManagerError, Readiness};

/// Largest signal number the handler table covers.
const MAX_SIGNO: usize = 64;

/// The self-pipe write fd, or -1. Read by the OS handler.
static SIG_WRITE_FD: AtomicI32 = AtomicI32::new(-1);
/// Subscribed signal numbers. Read by the OS handler.
static SUBSCRIBED: [AtomicBool; MAX_SIGNO + 1] = [const { AtomicBool::new(false) }; MAX_SIGNO + 1];
/// OS handler invocations currently between their fd load and their write.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
/// The pid of the process that owns the manager, or 0. A child created by
/// `fork` without `exec` inherits the handler and the pipe's write end, so the
/// handler compares `getpid()` against this before writing.
static OWNER_PID: AtomicI32 = AtomicI32::new(0);

/// The native number of a catalog signal on this platform, if the catalog
/// marks it native here and it fits the handler table.
fn signo(id: &str) -> Option<c_int> {
    let platform = Platform::current()?;
    let n = catalog::signal_by_id(id)?.number(platform)?;
    let idx = usize::try_from(n).ok()?;
    (1..=MAX_SIGNO).contains(&idx).then_some(n)
}

/// Whether this platform can receive the catalog signal.
pub(super) fn receivable(id: &str) -> bool {
    signo(id).is_some()
}

// ---------------------------------------------------------------------------
// OS handler
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "emscripten", target_os = "hurd"))]
fn errno_location() -> *mut c_int {
    // SAFETY: no preconditions; returns the calling thread's errno slot.
    unsafe { libc::__errno_location() }
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
fn errno_location() -> *mut c_int {
    // SAFETY: no preconditions; returns the calling thread's errno slot.
    unsafe { libc::__error() }
}

#[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
fn errno_location() -> *mut c_int {
    // SAFETY: no preconditions; returns the calling thread's errno slot.
    unsafe { libc::__errno() }
}

/// The OS signal handler. Async-signal-safe: it saves and restores errno,
/// uses only lock-free atomics and one `write`, and never allocates, locks,
/// panics or calls user code.
///
/// In a child forked without `exec`, the handler does not write to the
/// inherited pipe, which would deliver the child's signal to the parent's
/// manager. It restores `SIG_DFL` for the signal and raises it again, so the
/// child gets the default action it would have had without a manager. The
/// manager only replaces `SIG_DFL` (contract section 3.1), so that is the
/// prior disposition.
extern "C" fn on_signal(signo: c_int) {
    let errno = errno_location();
    // SAFETY: `errno` points at this thread's errno slot, valid for the
    // thread's lifetime.
    let saved_errno = unsafe { errno.read() };
    // SAFETY: getpid has no preconditions and is async-signal-safe.
    if unsafe { libc::getpid() } != OWNER_PID.load(Ordering::SeqCst) {
        default_and_reraise(signo);
        // SAFETY: as above.
        unsafe { errno.write(saved_errno) };
        return;
    }
    IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
    let subscribed = usize::try_from(signo)
        .ok()
        .and_then(|i| SUBSCRIBED.get(i))
        .is_some_and(|flag| flag.load(Ordering::SeqCst));
    if subscribed {
        let fd = SIG_WRITE_FD.load(Ordering::SeqCst);
        if let (true, Ok(byte)) = (fd >= 0, u8::try_from(signo)) {
            // SAFETY: `fd` is the self-pipe write end; release keeps it open
            // until IN_FLIGHT drains. The buffer is one valid byte. A full
            // pipe returns EAGAIN and the byte is dropped (contract 3.1).
            unsafe { libc::write(fd, ptr::from_ref(&byte).cast(), 1) };
        }
    }
    IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    // SAFETY: as above.
    unsafe { errno.write(saved_errno) };
}

/// Restore `SIG_DFL` for `signo` and raise it again. Used by the handler in a
/// forked child. `sigemptyset`, `sigaction` and `raise` are async-signal-safe.
/// The signal is blocked while the handler runs, so the default action takes
/// effect when the handler returns.
fn default_and_reraise(signo: c_int) {
    // SAFETY: an all-zero `sigaction` is a valid value to fill in.
    let mut sa: libc::sigaction = unsafe { MaybeUninit::zeroed().assume_init() };
    sa.sa_sigaction = libc::SIG_DFL;
    // SAFETY: `sa.sa_mask` is a valid sigset_t; `sa` is fully initialized and
    // the old-action pointer may be null. raise has no preconditions.
    unsafe {
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(signo, &sa, ptr::null_mut());
        libc::raise(signo);
    }
}

// ---------------------------------------------------------------------------
// Small libc wrappers
// ---------------------------------------------------------------------------

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// A nonblocking, close-on-exec pipe: `(read, write)`.
fn pipe() -> Result<(OwnedFd, OwnedFd), ManagerError> {
    let mut fds: [c_int; 2] = [-1, -1];
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        // SAFETY: `fds` is a valid two-element buffer.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(ManagerError::last_os("pipe2"));
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        // SAFETY: `fds` is a valid two-element buffer.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(ManagerError::last_os("pipe"));
        }
    }
    // SAFETY: the pipe call succeeded and returned two fresh descriptors that
    // nothing else owns.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        set_cloexec_nonblock(&read)?;
        set_cloexec_nonblock(&write)?;
    }
    Ok((read, write))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
fn set_cloexec_nonblock(fd: &OwnedFd) -> Result<(), ManagerError> {
    let raw = fd.as_raw_fd();
    // SAFETY: `raw` is an open descriptor we own; F_GETFD/F_SETFD/F_GETFL/
    // F_SETFL take and return plain integers.
    let ok = unsafe {
        let fdflags = libc::fcntl(raw, libc::F_GETFD);
        let flflags = libc::fcntl(raw, libc::F_GETFL);
        fdflags >= 0
            && flflags >= 0
            && libc::fcntl(raw, libc::F_SETFD, fdflags | libc::FD_CLOEXEC) == 0
            && libc::fcntl(raw, libc::F_SETFL, flflags | libc::O_NONBLOCK) == 0
    };
    if ok {
        Ok(())
    } else {
        Err(ManagerError::last_os("fcntl"))
    }
}

/// A zeroed `sigaction`.
fn zeroed_action() -> libc::sigaction {
    // SAFETY: `sigaction` is a plain C struct of integers, a bit set and
    // nullable function pointers; all-zero is a valid value (SIG_DFL, empty
    // flags).
    unsafe { MaybeUninit::<libc::sigaction>::zeroed().assume_init() }
}

/// Read the current action for `signo` without changing it.
fn query_action(signo: c_int) -> Result<libc::sigaction, ManagerError> {
    let mut old = zeroed_action();
    // SAFETY: a null `act` only queries; `old` is valid writable storage.
    let rc = unsafe { libc::sigaction(signo, ptr::null(), &mut old) };
    if rc == 0 {
        Ok(old)
    } else {
        Err(ManagerError::last_os("sigaction"))
    }
}

/// Install `act` for `signo` and return the action it replaced.
fn swap_action(signo: c_int, act: &libc::sigaction) -> Result<libc::sigaction, ManagerError> {
    let mut old = zeroed_action();
    // SAFETY: `act` and `old` are valid; `act` names `on_signal`, a valid
    // async-signal-safe handler for the life of the process.
    let rc = unsafe { libc::sigaction(signo, act, &mut old) };
    if rc == 0 {
        Ok(old)
    } else {
        Err(ManagerError::last_os("sigaction"))
    }
}

/// Restore a saved action. Best effort: sigaction only fails for an invalid
/// signal number, which was validated at start.
fn restore_action(signo: c_int, act: &libc::sigaction) {
    // SAFETY: `act` is an action previously returned by sigaction for this
    // signal, so it is valid to reinstall.
    unsafe { libc::sigaction(signo, act, ptr::null_mut()) };
}

fn sigset(signos: &[c_int]) -> libc::sigset_t {
    let mut set = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: sigemptyset initialises the set before any read; sigaddset
    // receives numbers validated to 1..=MAX_SIGNO.
    unsafe {
        libc::sigemptyset(set.as_mut_ptr());
        for &s in signos {
            libc::sigaddset(set.as_mut_ptr(), s);
        }
        set.assume_init()
    }
}

/// Change the calling thread's signal mask and return the previous mask.
fn thread_mask(how: c_int, set: &libc::sigset_t) -> Result<libc::sigset_t, ManagerError> {
    let mut old = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `set` is initialised and `old` is valid writable storage that
    // pthread_sigmask fills on success.
    let rc = unsafe { libc::pthread_sigmask(how, set, old.as_mut_ptr()) };
    if rc == 0 {
        // SAFETY: pthread_sigmask succeeded and wrote `old`.
        Ok(unsafe { old.assume_init() })
    } else {
        Err(ManagerError::Os {
            op: "pthread_sigmask",
            errno: rc,
        })
    }
}

/// Read everything currently in a nonblocking pipe.
fn drain(fd: RawFd, mut each: impl FnMut(u8)) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `fd` is an open pipe read end; `buf` is valid for
        // `buf.len()` writable bytes.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        match usize::try_from(n) {
            Ok(0) => break,
            Ok(n) => buf[..n].iter().copied().for_each(&mut each),
            Err(_) if errno() == libc::EINTR => {}
            Err(_) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Waker
// ---------------------------------------------------------------------------

struct WakePipe {
    read: OwnedFd,
    write: OwnedFd,
}

/// Wakes the dispatch thread. Holds the wake pipe open for as long as any
/// handle to it exists, so a late `wake` never writes to a reused fd.
pub(super) struct Waker(Arc<WakePipe>);

impl Waker {
    pub(super) fn wake(&self) {
        let byte = 0u8;
        // SAFETY: the write end is open while `self` lives; one valid byte.
        // EAGAIN on a full pipe is fine: the dispatcher is already due to
        // wake.
        unsafe { libc::write(self.0.write.as_raw_fd(), ptr::from_ref(&byte).cast(), 1) };
    }
}

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

pub(super) struct Backend {
    /// Self-pipe ends; `None` after release.
    sig_read: Option<OwnedFd>,
    sig_write: Option<OwnedFd>,
    wake: Arc<WakePipe>,
    /// `(signo, catalog id)` for every subscription, in catalog order.
    table: Vec<(c_int, &'static str)>,
    /// Actions replaced at start, in install order, restored at release.
    saved: Vec<(c_int, libc::sigaction)>,
    released: bool,
}

impl Backend {
    /// Claim process ownership and install the handlers (contract 3.1).
    pub(super) fn start(
        subscriptions: &[&'static str],
    ) -> Result<(Backend, Waker, Readiness), ManagerError> {
        let mut table = Vec::with_capacity(subscriptions.len());
        for &id in subscriptions {
            let n = signo(id).ok_or(ManagerError::UnsupportedSignal { signal: id })?;
            table.push((n, id));
        }

        acquire_active()?;
        let pipes = pipe().and_then(|s| pipe().map(|w| (s, w)));
        let ((sig_read, sig_write), (wake_read, wake_write)) = match pipes {
            Ok(p) => p,
            Err(e) => {
                release_active();
                return Err(e);
            }
        };

        // From here on `backend` owns the process-global state: dropping it
        // (including on an error return below) runs `release`.
        // SAFETY: getpid has no preconditions.
        OWNER_PID.store(unsafe { libc::getpid() }, Ordering::SeqCst);
        SIG_WRITE_FD.store(sig_write.as_raw_fd(), Ordering::SeqCst);
        for &(n, _) in &table {
            set_subscribed(n, true);
        }
        let mut backend = Backend {
            sig_read: Some(sig_read),
            sig_write: Some(sig_write),
            wake: Arc::new(WakePipe {
                read: wake_read,
                write: wake_write,
            }),
            table,
            saved: Vec::new(),
            released: false,
        };
        let readiness = backend.install()?;
        let waker = Waker(Arc::clone(&backend.wake));
        Ok((backend, waker, readiness))
    }

    /// Swap in the handler with the subscribed signals blocked on this
    /// thread.
    fn install(&mut self) -> Result<Readiness, ManagerError> {
        let numbers: Vec<c_int> = self.table.iter().map(|&(n, _)| n).collect();
        let set = sigset(&numbers);
        let old_mask = thread_mask(libc::SIG_BLOCK, &set)?;
        let result = self.install_blocked(set);
        // Restoring a mask returned by pthread_sigmask cannot fail.
        let _ = thread_mask(libc::SIG_SETMASK, &old_mask);
        result
    }

    fn install_blocked(&mut self, mask: libc::sigset_t) -> Result<Readiness, ManagerError> {
        let mut act = zeroed_action();
        act.sa_sigaction = on_signal as extern "C" fn(c_int) as libc::sighandler_t;
        act.sa_mask = mask;
        act.sa_flags = libc::SA_RESTART;

        let mut registered = Vec::new();
        let mut skipped = Vec::new();
        for i in 0..self.table.len() {
            let (n, id) = self.table[i];
            let previous = query_action(n)?;
            if previous.sa_sigaction == libc::SIG_IGN {
                // Preserve nohup / background-job semantics.
                set_subscribed(n, false);
                skipped.push(id);
                continue;
            }
            if previous.sa_sigaction != libc::SIG_DFL {
                return Err(ManagerError::ForeignHandler { signal: id });
            }
            let replaced = swap_action(n, &act)?;
            self.saved.push((n, replaced));
            if replaced.sa_sigaction != libc::SIG_DFL {
                // Changed between the query and the swap: refuse, and let
                // release put the replaced action back.
                return Err(ManagerError::ForeignHandler { signal: id });
            }
            registered.push(id);
        }
        Ok(Readiness::new(registered, skipped))
    }

    /// Block until a signal arrives, the waker fires, or `timeout` passes.
    /// Appends received catalog ids to `out`.
    pub(super) fn wait(&mut self, timeout: Option<Duration>, out: &mut Vec<&'static str>) {
        let Some(sig_read) = self.sig_read.as_ref() else {
            return;
        };
        let mut fds = [
            libc::pollfd {
                fd: sig_read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.read.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout_ms: c_int = match timeout {
            None => -1,
            // Round up so a wake never lands just before the deadline.
            Some(d) => c_int::try_from(d.as_nanos().div_ceil(1_000_000)).unwrap_or(c_int::MAX),
        };
        // SAFETY: `fds` is a valid array of two pollfd entries for open fds.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if rc <= 0 {
            // Timeout or EINTR: the dispatcher re-evaluates and waits again.
            return;
        }
        if fds[0].revents != 0 {
            let table = &self.table;
            drain(fds[0].fd, |byte| {
                if let Some(&(_, id)) = table.iter().find(|&&(n, _)| n == c_int::from(byte)) {
                    out.push(id);
                }
            });
        }
        if fds[1].revents != 0 {
            drain(fds[1].fd, |_| {});
        }
    }

    /// Restore every saved action, then drop the handler state, then give up
    /// process ownership (contract 3.1 items 4 and 5). Idempotent.
    pub(super) fn release(&mut self) {
        if self.released {
            return;
        }
        self.released = true;

        let numbers: Vec<c_int> = self.saved.iter().map(|&(n, _)| n).collect();
        let set = sigset(&numbers);
        let old_mask = thread_mask(libc::SIG_BLOCK, &set).ok();
        for (n, act) in self.saved.drain(..).rev() {
            restore_action(n, &act);
        }
        if let Some(old) = old_mask {
            let _ = thread_mask(libc::SIG_SETMASK, &old);
        }

        // Every disposition is restored; no new handler invocation can start.
        // Wait out any invocation still running on another thread before the
        // fd it may hold is closed.
        for &(n, _) in &self.table {
            set_subscribed(n, false);
        }
        SIG_WRITE_FD.store(-1, Ordering::SeqCst);
        // OWNER_PID is deliberately left set. An invocation that started
        // before the restore and has not read it yet must still see its own
        // pid; reading 0 would send it down the forked-child path and apply
        // the default action to this process. The next start overwrites it.
        while IN_FLIGHT.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
        self.sig_write = None;
        self.sig_read = None;

        release_active();
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.release();
    }
}

fn set_subscribed(n: c_int, on: bool) {
    if let Some(flag) = usize::try_from(n).ok().and_then(|i| SUBSCRIBED.get(i)) {
        flag.store(on, Ordering::SeqCst);
    }
}
