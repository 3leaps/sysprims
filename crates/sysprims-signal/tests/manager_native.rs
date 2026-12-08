//! Isolated child-process qualification of the native signal manager backend
//! (contract section 4).
//!
//! This binary uses a custom harness. Run without the scenario variable, it
//! is the parent: it re-executes itself once per scenario with
//! `SYSPRIMS_MANAGER_NATIVE_SCENARIO` set, and asserts on the lines the child
//! prints. Each child creates its own manager and changes only its own
//! dispositions.
//!
//! # PID safety (ADR-0011)
//!
//! - Unix: a child signals only itself, with `libc::raise`. The parent sends
//!   no signals; it only reaps (and on timeout kills) the child it spawned.
//! - Windows: the parent sends `CTRL_BREAK_EVENT` only to the process group
//!   of a child it spawned with `CREATE_NEW_PROCESS_GROUP`, addressed by that
//!   child's own pid (never group 0).

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const SCENARIO_ENV: &str = "SYSPRIMS_MANAGER_NATIVE_SCENARIO";
const CHILD_TIMEOUT: Duration = Duration::from_secs(60);

fn main() {
    if let Ok(name) = std::env::var(SCENARIO_ENV) {
        child::run(&name);
        return;
    }
    let mut failed = Vec::new();
    let all = parent::scenarios();
    println!("\nrunning {} manager_native scenarios", all.len());
    for s in &all {
        match parent::run(s) {
            Ok(()) => println!("scenario {} ... ok", s.name),
            Err(e) => {
                println!("scenario {} ... FAILED\n{e}", s.name);
                failed.push(s.name);
            }
        }
    }
    if failed.is_empty() {
        println!("\nmanager_native: {} passed", all.len());
    } else {
        println!("\nmanager_native: failed: {failed:?}");
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------
// Parent
// ---------------------------------------------------------------------------

mod parent {
    use super::*;

    /// What the parent does when the child prints a given line.
    pub type Interact = fn(&Child, &str) -> Result<(), String>;

    pub struct Scenario {
        pub name: &'static str,
        pub expected: &'static [&'static str],
        /// Expected exit code (`Some(0)` for a clean child).
        pub exit_code: Option<i32>,
        pub interact: Option<Interact>,
        #[cfg(windows)]
        pub new_process_group: bool,
    }

    const fn scenario(name: &'static str, expected: &'static [&'static str]) -> Scenario {
        Scenario {
            name,
            expected,
            exit_code: Some(0),
            interact: None,
            #[cfg(windows)]
            new_process_group: false,
        }
    }

    #[cfg(unix)]
    pub fn scenarios() -> Vec<Scenario> {
        vec![
            scenario(
                "readiness",
                &[
                    "registered=hup,int,term",
                    "skipped=",
                    "disp_hup=handler",
                    "disp_int=handler",
                    "disp_term=handler",
                    "stopped=true",
                    "done",
                ],
            ),
            scenario(
                "fork_child_signal_stays_in_child",
                &[
                    "grandchild=signaled:usr1",
                    "manager_saw_grandchild=false",
                    "manager_saw_own=true",
                    "done",
                ],
            ),
            scenario(
                "deliver_order",
                &["handler=a:usr1", "handler=b:usr1", "handler=c:usr1", "done"],
            ),
            scenario(
                "term_delivery",
                &[
                    "handler=term",
                    "hook=2",
                    "hook=1",
                    "stopped=true",
                    "disp_term=dfl",
                    "done",
                ],
            ),
            scenario(
                "double_tap_during_blocked_hook",
                &[
                    "handler=int",
                    "hook=blocked",
                    "diag=force_exit_requested code=42 reason=double_tap",
                    "exit_adapter=42",
                    "stopped=true",
                    "disp_int=dfl",
                    "done",
                ],
            ),
            scenario(
                "stop_before_start",
                &[
                    "start=stopped",
                    "is_stopped=true",
                    "waited=true",
                    "disp_int=dfl",
                    "disp_term=dfl",
                    "restart=stopped",
                    "done",
                ],
            ),
            scenario(
                "already_active",
                &[
                    "m1=ok",
                    "m2=already_active",
                    "m1_stopped=true",
                    "m2_retry=ok",
                    "m2_dropped=true",
                    "m3=ok",
                    "done",
                ],
            ),
            scenario(
                "sig_ign_skip",
                &[
                    "registered=int,term",
                    "skipped=hup",
                    "disp_hup=ign",
                    "stopped=true",
                    "disp_hup=ign",
                    "done",
                ],
            ),
            scenario(
                "foreign_handler",
                &[
                    "start=foreign_handler signal=term",
                    "disp_hup=dfl",
                    "disp_int=dfl",
                    "disp_term=foreign",
                    "after=ok",
                    "done",
                ],
            ),
            scenario(
                "restore_after_release",
                &[
                    "disp_int=handler",
                    "disp_term=handler",
                    "disp_usr1=handler",
                    "stopped=true",
                    "disp_int=dfl",
                    "disp_term=dfl",
                    "disp_usr1=dfl",
                    "done",
                ],
            ),
            scenario(
                "sigpipe_untouched",
                &[
                    "registered=int,term",
                    "disp_pipe=foreign",
                    "stopped=true",
                    "disp_pipe=foreign",
                    "done",
                ],
            ),
        ]
    }

    #[cfg(windows)]
    pub fn scenarios() -> Vec<Scenario> {
        vec![
            scenario(
                "win_lifecycle",
                &[
                    "registered=int,term",
                    "skipped=",
                    "m2=already_active",
                    "m1_stopped=true",
                    "m3=ok",
                    "done",
                ],
            ),
            scenario(
                "win_unsupported",
                &[
                    "start=unsupported_signal signal=hup",
                    "handle=unsupported_signal",
                    "after=ok",
                    "done",
                ],
            ),
            scenario(
                "win_stop_before_start",
                &["start=stopped", "is_stopped=true", "waited=true", "done"],
            ),
            Scenario {
                name: "win_ctrl_break",
                expected: &[
                    "registered=int,quit,term",
                    "ready",
                    "handler=quit",
                    "stopped=true",
                    "released",
                ],
                // After release a CTRL_BREAK reaches the default handler,
                // which ends the process with STATUS_CONTROL_C_EXIT.
                exit_code: Some(0xC000_013A_u32 as i32),
                interact: Some(windows_break),
                new_process_group: true,
            },
        ]
    }

    /// Send CTRL_BREAK to the spawned child's own process group.
    #[cfg(windows)]
    fn windows_break(child: &Child, line: &str) -> Result<(), String> {
        use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
        if line != "ready" && line != "released" {
            return Ok(());
        }
        let pid = child.id();
        // Never address group 0 (every process on the console).
        if pid == 0 {
            return Err("child pid is 0".to_owned());
        }
        // SAFETY: plain Win32 call. The group id is the pid of a child we
        // spawned with CREATE_NEW_PROCESS_GROUP, so only that child's group
        // receives the event.
        let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
        if ok == 0 {
            return Err(format!(
                "GenerateConsoleCtrlEvent failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    pub fn run(s: &Scenario) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(exe);
        cmd.env(SCENARIO_ENV, s.name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        if s.new_process_group {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;

        let stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let (line_tx, line_rx) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        });
        let err_reader = thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr.read_to_string(&mut s);
            s
        });

        let deadline = Instant::now() + CHILD_TIMEOUT;
        let mut lines = Vec::new();
        let mut failure = None;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match line_rx.recv_timeout(left) {
                Ok(line) => {
                    if let Some(interact) = s.interact {
                        if let Err(e) = interact(&child, &line) {
                            failure = Some(e);
                        }
                    }
                    lines.push(line);
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    failure = Some("child timed out".to_owned());
                    // Only ever the child this function spawned.
                    let _ = child.kill();
                    break;
                }
            }
        }
        let status = child.wait().map_err(|e| e.to_string())?;
        let _ = reader.join();
        let stderr = err_reader.join().unwrap_or_default();

        let report = |why: String| {
            format!(
                "  {why}\n  status: {status:?}\n  stdout: {lines:#?}\n  expected: {:#?}\n  stderr:\n{stderr}",
                s.expected
            )
        };
        if let Some(f) = failure {
            return Err(report(f));
        }
        if status.code() != s.exit_code {
            return Err(report(format!(
                "exit code {:?}, expected {:?}",
                status.code(),
                s.exit_code
            )));
        }
        if lines != s.expected {
            return Err(report("stdout mismatch".to_owned()));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Child
// ---------------------------------------------------------------------------

mod child {
    use std::sync::mpsc;
    use std::sync::Mutex;
    use std::time::Duration;

    use sysprims_signal::manager::{GraceMs, ManagerError, Policy, Readiness, SignalManager};

    pub const WAIT: Duration = Duration::from_secs(20);

    pub fn policy(subs: &[&str]) -> Policy {
        Policy::new(subs, None, GraceMs::default()).expect("valid policy")
    }

    pub fn err_line(e: &ManagerError) -> String {
        match e {
            ManagerError::ForeignHandler { signal }
            | ManagerError::UnsupportedSignal { signal } => {
                format!("{} signal={signal}", e.code())
            }
            _ => e.code().to_owned(),
        }
    }

    pub fn run(name: &str) {
        #[cfg(unix)]
        unix::prelude();
        match name {
            #[cfg(unix)]
            "readiness" => unix::readiness(),
            #[cfg(unix)]
            "deliver_order" => unix::deliver_order(),
            #[cfg(unix)]
            "fork_child_signal_stays_in_child" => unix::fork_child_signal_stays_in_child(),
            #[cfg(unix)]
            "term_delivery" => unix::term_delivery(),
            #[cfg(unix)]
            "double_tap_during_blocked_hook" => unix::double_tap_during_blocked_hook(),
            #[cfg(unix)]
            "stop_before_start" => unix::stop_before_start(),
            #[cfg(unix)]
            "already_active" => unix::already_active(),
            #[cfg(unix)]
            "sig_ign_skip" => unix::sig_ign_skip(),
            #[cfg(unix)]
            "foreign_handler" => unix::foreign_handler(),
            #[cfg(unix)]
            "restore_after_release" => unix::restore_after_release(),
            #[cfg(unix)]
            "sigpipe_untouched" => unix::sigpipe_untouched(),
            #[cfg(windows)]
            "win_lifecycle" => windows::lifecycle(),
            #[cfg(windows)]
            "win_unsupported" => windows::unsupported(),
            #[cfg(windows)]
            "win_stop_before_start" => windows::stop_before_start(),
            #[cfg(windows)]
            "win_ctrl_break" => windows::ctrl_break(),
            other => panic!("unknown scenario {other:?}"),
        }
    }

    fn readiness_lines(r: &Readiness) {
        println!("registered={}", r.registered.join(","));
        println!("skipped={}", r.skipped_ignored.join(","));
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use sysprims_signal::manager::{Diagnostic, DoubleTap, ExitAdapter};

        const RESET: [libc::c_int; 6] = [
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGUSR1,
            libc::SIGUSR2,
        ];

        extern "C" fn foreign(_: libc::c_int) {}

        fn set_handler(signo: libc::c_int, handler: libc::sighandler_t) {
            // SAFETY: zeroed sigaction is valid (SIG_DFL, no flags); the
            // handler is SIG_DFL, SIG_IGN or `foreign`, a valid no-op.
            unsafe {
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = handler;
                libc::sigemptyset(&mut act.sa_mask);
                assert_eq!(libc::sigaction(signo, &act, std::ptr::null_mut()), 0);
            }
        }

        fn foreign_ptr() -> libc::sighandler_t {
            foreign as extern "C" fn(libc::c_int) as libc::sighandler_t
        }

        /// Deterministic start state regardless of how the test runner was
        /// launched (nohup, background job, blocked masks).
        pub fn prelude() {
            for s in RESET {
                set_handler(s, libc::SIG_DFL);
            }
            // SAFETY: plain mask manipulation on the main thread.
            unsafe {
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                for s in RESET {
                    libc::sigaddset(&mut set, s);
                }
                assert_eq!(
                    libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()),
                    0
                );
            }
        }

        fn disp(signo: libc::c_int) -> &'static str {
            // SAFETY: a null `act` only queries; `old` is writable storage.
            let old = unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(signo, std::ptr::null(), &mut old), 0);
                old
            };
            match old.sa_sigaction {
                libc::SIG_DFL => "dfl",
                libc::SIG_IGN => "ign",
                h if h == foreign_ptr() => "foreign",
                _ => "handler",
            }
        }

        fn print_disp(name: &str, signo: libc::c_int) {
            println!("disp_{name}={}", disp(signo));
        }

        /// Raise a signal to this process only.
        fn raise(signo: libc::c_int) {
            // SAFETY: raise targets the calling thread of this process only.
            assert_eq!(unsafe { libc::raise(signo) }, 0);
        }

        pub fn readiness() {
            let m = SignalManager::new(policy(&["hup", "int", "term"]));
            let r = m.start().expect("start");
            readiness_lines(&r);
            print_disp("hup", libc::SIGHUP);
            print_disp("int", libc::SIGINT);
            print_disp("term", libc::SIGTERM);
            m.stop();
            m.wait();
            println!("stopped={}", m.is_stopped());
            println!("done");
        }

        pub fn deliver_order() {
            let m = SignalManager::new(policy(&["int", "term", "usr1"]));
            let (tx, rx) = mpsc::channel();
            let mut regs = Vec::new();
            for name in ["a", "b", "c"] {
                regs.push(
                    m.handle("usr1", move |s| println!("handler={name}:{s}"))
                        .expect("handle"),
                );
            }
            let tx = Mutex::new(tx);
            regs.push(
                m.handle("usr1", move |_| {
                    let _ = tx.lock().unwrap().send(());
                })
                .expect("handle"),
            );
            m.start().expect("start");
            raise(libc::SIGUSR1);
            rx.recv_timeout(WAIT).expect("handlers ran");
            drop(m);
            println!("done");
        }

        /// A child forked without exec inherits the handler and the pipe. Its
        /// own signal must take the default action in the child and never
        /// reach this process's manager.
        pub fn fork_child_signal_stays_in_child() {
            let m = SignalManager::new(policy(&["int", "term", "usr1"]));
            let (tx, rx) = mpsc::channel();
            let tx = Mutex::new(tx);
            let _r = m
                .handle("usr1", move |_| {
                    let _ = tx.lock().unwrap().send(());
                })
                .expect("handle");
            m.start().expect("start");
            // SAFETY: the forked child only calls the async-signal-safe
            // `raise` (to itself) and `_exit`.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                // SAFETY: as above.
                unsafe {
                    libc::raise(libc::SIGUSR1);
                    libc::_exit(7);
                }
            }
            let mut status: libc::c_int = 0;
            // SAFETY: waits only for the child forked above.
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(rc, pid, "waitpid");
            if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGUSR1 {
                println!("grandchild=signaled:usr1");
            } else {
                println!("grandchild=status:{status}");
            }
            let saw = rx.recv_timeout(Duration::from_millis(300)).is_ok();
            println!("manager_saw_grandchild={saw}");
            raise(libc::SIGUSR1);
            println!("manager_saw_own={}", rx.recv_timeout(WAIT).is_ok());
            drop(m);
            println!("done");
        }

        pub fn term_delivery() {
            let m = SignalManager::new(Policy::default());
            let _r = m
                .handle("term", |s| println!("handler={s}"))
                .expect("handle");
            m.on_shutdown(|| println!("hook=1"));
            m.on_shutdown(|| println!("hook=2"));
            m.start().expect("start");
            raise(libc::SIGTERM);
            m.wait();
            println!("stopped={}", m.is_stopped());
            print_disp("term", libc::SIGTERM);
            println!("done");
        }

        pub fn double_tap_during_blocked_hook() {
            let p = Policy::new(
                &["int", "term"],
                Some(DoubleTap {
                    window_ms: 10_000,
                    exit_code: 42,
                }),
                GraceMs::default(),
            )
            .expect("policy");
            let m = SignalManager::new(p);
            m.on_diagnostic(|d| {
                if let Diagnostic::ForceExitRequested { code, reason } = d {
                    println!("diag={} code={code} reason={}", d.code(), reason.as_str());
                }
            });
            m.set_exit_adapter(ExitAdapter::Custom(Box::new(|code| {
                println!("exit_adapter={code}");
            })));
            let _r = m
                .handle("int", |s| println!("handler={s}"))
                .expect("handle");
            let (started_tx, started_rx) = mpsc::channel();
            m.on_shutdown(move || {
                println!("hook=blocked");
                let _ = started_tx.send(());
                // Block the callback worker for good; the process exits below.
                loop {
                    std::thread::park();
                }
            });
            m.start().expect("start");
            raise(libc::SIGINT);
            started_rx.recv_timeout(WAIT).expect("hook started");
            raise(libc::SIGINT);
            m.wait();
            println!("stopped={}", m.is_stopped());
            print_disp("int", libc::SIGINT);
            println!("done");
            // The worker is parked inside the hook; end the process directly.
            std::process::exit(0);
        }

        pub fn stop_before_start() {
            let m = SignalManager::new(Policy::default());
            m.stop();
            println!("start={}", err_line(&m.start().unwrap_err()));
            println!("is_stopped={}", m.is_stopped());
            m.wait();
            println!("waited=true");
            print_disp("int", libc::SIGINT);
            print_disp("term", libc::SIGTERM);
            m.stop();
            println!("restart={}", err_line(&m.start().unwrap_err()));
            drop(m);
            println!("done");
        }

        pub fn already_active() {
            let m1 = SignalManager::new(Policy::default());
            let m2 = SignalManager::new(Policy::default());
            m1.start().expect("m1 start");
            println!("m1=ok");
            println!("m2={}", err_line(&m2.start().unwrap_err()));
            m1.stop();
            m1.stop();
            m1.wait();
            m1.stop();
            println!("m1_stopped={}", m1.is_stopped());
            m2.start().expect("m2 retry");
            println!("m2_retry=ok");
            drop(m2);
            println!("m2_dropped=true");
            let m3 = SignalManager::new(Policy::default());
            m3.start().expect("m3 start");
            println!("m3=ok");
            drop(m3);
            drop(m1);
            println!("done");
        }

        pub fn sig_ign_skip() {
            set_handler(libc::SIGHUP, libc::SIG_IGN);
            let m = SignalManager::new(policy(&["hup", "int", "term"]));
            let r = m.start().expect("start");
            readiness_lines(&r);
            print_disp("hup", libc::SIGHUP);
            m.stop();
            m.wait();
            println!("stopped={}", m.is_stopped());
            print_disp("hup", libc::SIGHUP);
            println!("done");
        }

        pub fn foreign_handler() {
            set_handler(libc::SIGTERM, foreign_ptr());
            // Catalog order hup, int, term: hup and int are installed before
            // term is refused, so the rollback is exercised.
            let m = SignalManager::new(policy(&["hup", "int", "term"]));
            println!("start={}", err_line(&m.start().unwrap_err()));
            print_disp("hup", libc::SIGHUP);
            print_disp("int", libc::SIGINT);
            print_disp("term", libc::SIGTERM);
            // Ownership was released: another manager can start.
            let m2 = SignalManager::new(policy(&["hup", "int"]));
            m2.start().expect("start after rollback");
            m2.stop();
            m2.wait();
            println!("after=ok");
            println!("done");
        }

        pub fn restore_after_release() {
            let m = SignalManager::new(policy(&["int", "term", "usr1"]));
            m.start().expect("start");
            print_disp("int", libc::SIGINT);
            print_disp("term", libc::SIGTERM);
            print_disp("usr1", libc::SIGUSR1);
            m.stop();
            m.wait();
            println!("stopped={}", m.is_stopped());
            print_disp("int", libc::SIGINT);
            print_disp("term", libc::SIGTERM);
            print_disp("usr1", libc::SIGUSR1);
            println!("done");
        }

        pub fn sigpipe_untouched() {
            // A foreign SIGPIPE handler would be refused if the manager
            // touched SIGPIPE; by default it must not.
            set_handler(libc::SIGPIPE, foreign_ptr());
            let m = SignalManager::new(Policy::default());
            let r = m.start().expect("start");
            println!("registered={}", r.registered.join(","));
            print_disp("pipe", libc::SIGPIPE);
            m.stop();
            m.wait();
            println!("stopped={}", m.is_stopped());
            print_disp("pipe", libc::SIGPIPE);
            println!("done");
        }
    }

    #[cfg(windows)]
    mod windows {
        use super::*;

        pub fn lifecycle() {
            let m1 = SignalManager::new(Policy::default());
            let r = m1.start().expect("m1 start");
            readiness_lines(&r);
            let m2 = SignalManager::new(Policy::default());
            println!("m2={}", err_line(&m2.start().unwrap_err()));
            m1.stop();
            m1.stop();
            m1.wait();
            println!("m1_stopped={}", m1.is_stopped());
            // The handler routine was removed and ownership released.
            let m3 = SignalManager::new(Policy::default());
            m3.start().expect("m3 start");
            println!("m3=ok");
            drop(m3);
            drop(m2);
            drop(m1);
            println!("done");
        }

        pub fn unsupported() {
            let m = SignalManager::new(policy(&["int", "hup"]));
            println!("start={}", err_line(&m.start().unwrap_err()));
            println!("handle={}", m.handle("hup", |_| {}).unwrap_err().code());
            drop(m);
            let m2 = SignalManager::new(Policy::default());
            m2.start().expect("start after refusal");
            m2.stop();
            m2.wait();
            println!("after=ok");
            println!("done");
        }

        pub fn stop_before_start() {
            let m = SignalManager::new(Policy::default());
            m.stop();
            println!("start={}", err_line(&m.start().unwrap_err()));
            println!("is_stopped={}", m.is_stopped());
            m.wait();
            println!("waited=true");
            println!("done");
        }

        /// The parent sends CTRL_BREAK on "ready" (handled: `quit`) and again
        /// on "released" (handler removed: the default ends the process).
        pub fn ctrl_break() {
            let m = SignalManager::new(policy(&["int", "quit", "term"]));
            let (tx, rx) = mpsc::channel();
            let tx = Mutex::new(tx);
            let _r = m
                .handle("quit", move |s| {
                    println!("handler={s}");
                    let _ = tx.lock().unwrap().send(());
                })
                .expect("handle");
            let r = m.start().expect("start");
            println!("registered={}", r.registered.join(","));
            println!("ready");
            rx.recv_timeout(WAIT).expect("CTRL_BREAK delivered");
            m.stop();
            m.wait();
            println!("stopped={}", m.is_stopped());
            println!("released");
            std::thread::sleep(WAIT);
            println!("not terminated after release");
            std::process::exit(3);
        }
    }
}
