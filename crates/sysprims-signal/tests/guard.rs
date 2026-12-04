//! `sysprims_signal::guard::GuardSignals` tests.
//!
//! These live in their own test binary, not in the library's unit tests:
//! only one signal manager can be active per process, and the library's
//! runtime unit tests start managers under their own private lock. Every test
//! here that starts a guard holds [`serial`].
//!
//! # PID safety (ADR-0011)
//!
//! No test here sends an OS signal. Signals are fed through
//! `SignalManager::inject` (feature `test-util`), which never leaves the
//! process. The double-tap test runs in a child process this binary spawns
//! of itself, because a double tap exits the process; the parent only waits
//! for (and on timeout kills) that child.

#![cfg(any(unix, windows))]

use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use sysprims_signal::guard::GuardSignals;

static SERIAL: Mutex<()> = Mutex::new(());

/// Generous upper bound for anything that should finish promptly.
const WAIT: Duration = Duration::from_secs(10);

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drop `gs` on a helper thread and fail if the drop does not finish within
/// [`WAIT`], instead of hanging the test binary.
fn drop_within_deadline(gs: GuardSignals) {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        drop(gs);
        let _ = tx.send(());
    });
    rx.recv_timeout(WAIT)
        .expect("GuardSignals drop must not hang");
}

fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + WAIT;
    while !cond() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

#[test]
fn starts_and_drops_cleanly() {
    let _g = serial();
    let gs = GuardSignals::start().expect("GuardSignals::start() should succeed");
    assert!(!gs.should_stop(), "should not be stopped initially");
    assert!(!gs.manager().is_stopped());
    drop_within_deadline(gs);
}

#[test]
fn request_stop_then_drop() {
    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    assert!(!gs.should_stop());
    gs.request_stop();
    assert!(gs.should_stop(), "should be stopped after request_stop()");
    assert!(
        wait_until(|| gs.manager().is_stopped()),
        "request_stop() should stop the signal manager"
    );
    drop_within_deadline(gs);
}

#[test]
fn stop_handle_from_another_thread() {
    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    let handle = gs.stop_handle();
    let handle2 = handle.clone();
    thread::spawn(move || handle2.stop()).join().unwrap();
    assert!(gs.should_stop());
    assert!(wait_until(|| gs.manager().is_stopped()));
    drop_within_deadline(gs);
    // A handle that outlives its guard is harmless.
    handle.stop();
}

#[test]
fn stop_flag_handle_sets_flag_only() {
    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    gs.stop_flag_handle().set();
    assert!(gs.should_stop());
    assert!(
        !gs.manager().is_stopped(),
        "the flag handle must not stop the manager"
    );
    drop_within_deadline(gs);
}

#[test]
fn second_start_while_active_fails() {
    let _g = serial();
    let first = GuardSignals::start().unwrap();
    let err = GuardSignals::start().expect_err("a second active guard must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("already active"),
        "error should say another manager is active: {msg}"
    );
    // The failed start must not disturb the first guard.
    assert!(!first.should_stop());
    assert!(!first.manager().is_stopped());
    drop_within_deadline(first);
}

#[test]
fn start_drop_start_in_sequence() {
    let _g = serial();
    for _ in 0..3 {
        let gs = GuardSignals::start().expect("start after a previous drop should succeed");
        assert!(!gs.should_stop());
        drop_within_deadline(gs);
    }
    // Also after a stop that came from a signal.
    #[cfg(feature = "test-util")]
    {
        let gs = GuardSignals::start().unwrap();
        gs.manager().inject("term");
        assert!(wait_until(|| gs.should_stop()));
        drop_within_deadline(gs);
        let gs = GuardSignals::start().expect("start after a signalled guard should succeed");
        drop_within_deadline(gs);
    }
}

#[cfg(feature = "test-util")]
#[test]
fn injected_term_sets_stop_flag() {
    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    gs.manager().inject("term");
    assert!(
        wait_until(|| gs.should_stop()),
        "should be stopped after injected term"
    );
    drop_within_deadline(gs);
}

#[cfg(feature = "test-util")]
#[test]
fn injected_int_sets_stop_flag() {
    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    gs.manager().inject("int");
    assert!(wait_until(|| gs.should_stop()));
    drop_within_deadline(gs);
}

/// After a signal the shutdown hook holds the listener open until the guard
/// is finished; dropping the guard in that state must release it and return.
#[cfg(feature = "test-util")]
#[test]
fn drop_after_injected_term_with_hook_latch_held() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let _g = serial();
    let gs = GuardSignals::start().unwrap();
    // Hooks run last registered first: this one runs just before the
    // guard's blocking hook, so it marks the chain as started.
    let chain_started = Arc::new(AtomicBool::new(false));
    {
        let chain_started = Arc::clone(&chain_started);
        gs.manager()
            .on_shutdown(move || chain_started.store(true, Ordering::SeqCst));
    }
    gs.manager().inject("term");
    assert!(wait_until(|| gs.should_stop()));
    assert!(wait_until(|| chain_started.load(Ordering::SeqCst)));
    // The guard's hook is now blocked on the latch: the listener stays up.
    thread::sleep(Duration::from_millis(100));
    assert!(
        !gs.manager().is_stopped(),
        "the shutdown hook must keep the listener active until the guard is finished"
    );
    drop_within_deadline(gs);
    // Ownership was released: a new guard can start.
    let gs = GuardSignals::start().expect("start after drop should succeed");
    drop_within_deadline(gs);
}

// ---------------------------------------------------------------------------
// Double tap, in an isolated child process
// ---------------------------------------------------------------------------

#[cfg(feature = "test-util")]
const DOUBLE_TAP_CHILD_ENV: &str = "SYSPRIMS_GUARD_DOUBLE_TAP_CHILD";

/// Child side. Does nothing unless this binary was re-executed by
/// [`double_tap_exits_with_130`]. A second injected `int` inside the catalog
/// window, sent after the first has reached the shutdown hook, must exit the
/// process with 130; reaching the end of this function is a failure.
#[cfg(feature = "test-util")]
#[test]
fn double_tap_child() {
    if std::env::var_os(DOUBLE_TAP_CHILD_ENV).is_none() {
        return;
    }
    let gs = GuardSignals::start().unwrap();
    gs.manager().inject("int");
    // Let the first tap finish its handler and reach the shutdown hook, so
    // the second tap only forces an exit if the hook kept the listener
    // active. 300 ms is well inside the 2 s catalog window.
    if !wait_until(|| gs.should_stop()) {
        std::process::exit(4);
    }
    thread::sleep(Duration::from_millis(300));
    gs.manager().inject("int");
    thread::sleep(WAIT);
    // Not reached when the double tap works.
    drop(gs);
    std::process::exit(3);
}

#[cfg(feature = "test-util")]
#[test]
fn double_tap_exits_with_130() {
    use std::process::{Command, Stdio};

    if std::env::var_os(DOUBLE_TAP_CHILD_ENV).is_some() {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "double_tap_child",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(DOUBLE_TAP_CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child test process");

    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            // Only ever the child this test spawned.
            let _ = child.kill();
            let _ = child.wait();
            panic!("double-tap child did not exit");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code(),
        Some(130),
        "a double tap must exit with the catalog code 130: {status:?}"
    );
}
