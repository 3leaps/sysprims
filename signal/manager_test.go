// SPDX-License-Identifier: MIT OR Apache-2.0

package signal

// Signal manager runtime unit tests (contract section 3). Signal events are
// injected through the unexported test channel, so these tests send no OS
// signal at all. Start still registers a real os/signal channel for the
// subscriptions (int and term only, which every OS supports).

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const managerTestTimeout = 10 * time.Second

// newInjectableManager returns a manager whose signal events can be injected
// with injectSignal. Cleanup stops it and waits for listener_stopped.
func newInjectableManager(t *testing.T, p *ManagerPolicy) *Manager {
	t.Helper()
	m := NewManager(p)
	m.inject = make(chan string)
	t.Cleanup(func() {
		m.Stop()
		waitClosed(t, m.done, "listener_stopped at cleanup")
	})
	return m
}

// injectSignal delivers a signal event to the dispatch goroutine. The test
// channel is unbuffered, so successive injections are reduced in order.
func injectSignal(t *testing.T, m *Manager, id string) {
	t.Helper()
	select {
	case m.inject <- id:
	case <-m.done:
		t.Fatalf("inject %s: the listener already stopped", id)
	case <-time.After(managerTestTimeout):
		t.Fatalf("inject %s: timed out", id)
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(managerTestTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// waitStopped waits for listener_stopped and then for the callback goroutine
// to drain, so every queued handler and hook has run.
func waitStopped(t *testing.T, m *Manager) {
	t.Helper()
	waitClosed(t, m.done, "listener_stopped")
	waitClosed(t, m.workerDone, "callback goroutine exit")
}

type callLog struct {
	mu      sync.Mutex
	entries []string
}

func (l *callLog) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, fmt.Sprintf(format, args...))
}

func (l *callLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string{}, l.entries...)
}

func (l *callLog) diagnosticSink(d Diagnostic) {
	if d.Kind == DiagnosticForceExitRequested {
		l.add("diag %s %s %d %s", d.Kind, d.Signal, d.Code, d.Reason)
		return
	}
	l.add("diag %s %s", d.Kind, d.Signal)
}

func assertLog(t *testing.T, l *callLog, want ...string) {
	t.Helper()
	if got := l.get(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls:\n got %q\nwant %q", got, want)
	}
}

func assertNotActive(t *testing.T) {
	t.Helper()
	if managerActive.Load() {
		t.Fatal("the process-wide active flag is still set")
	}
}

func mustPolicy(t *testing.T, subs []string, dt *DoubleTap, grace GraceMs) *ManagerPolicy {
	t.Helper()
	p, err := NewManagerPolicy(subs, dt, grace)
	if err != nil {
		t.Fatalf("NewManagerPolicy: %v", err)
	}
	return p
}

func ms(v uint64) *uint64 { return &v }

func TestManagerDeliverOrderAndLIFOHooks(t *testing.T) {
	m := newInjectableManager(t, nil)
	var log callLog
	for _, name := range []string{"int-a", "int-b"} {
		if _, err := m.Handle("int", func(s string) { log.add("%s %s", name, s) }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Handle("term", func(s string) { log.add("term-a %s", s) }); err != nil {
		t.Fatal(err)
	}
	hookStarted := make(chan struct{})
	release := make(chan struct{})
	m.OnShutdown(func() { log.add("hook-1") })
	m.OnShutdown(func() {
		log.add("hook-2")
		close(hookStarted)
		<-release
	})

	ready, err := m.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !reflect.DeepEqual(ready.Subscribed, []string{"int", "term"}) || ready.Skipped == nil || len(ready.Skipped) != 0 {
		t.Fatalf("readiness = %+v, want subscribed [int term] and no skipped", ready)
	}
	if !managerActive.Load() {
		t.Fatal("the active flag is not set after Start")
	}

	injectSignal(t, m, "int")
	waitClosed(t, hookStarted, "hook-2 to start")
	// A term while shutting down is delivered (row 13) and runs after the
	// hook chain already queued.
	injectSignal(t, m, "term")
	if m.Stopped() {
		t.Fatal("stopped while a hook is still running")
	}
	close(release)
	waitStopped(t, m)
	assertLog(t, &log, "int-a int", "int-b int", "hook-2", "hook-1", "term-a term")
	if !m.Stopped() {
		t.Fatal("Stopped() = false after listener_stopped")
	}
	assertNotActive(t)
}

func TestManagerPanicIsolation(t *testing.T) {
	m := newInjectableManager(t, nil)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	m.OnDiagnostic(func(Diagnostic) { panic("sink panics are ignored") })
	if _, err := m.Handle("int", func(string) { panic("handler payload") }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Handle("int", func(s string) { log.add("handler-after-panic %s", s) }); err != nil {
		t.Fatal(err)
	}
	m.OnShutdown(func() { log.add("hook-after-panic") })
	m.OnShutdown(func() { panic(errors.New("hook payload")) })

	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "int")
	waitStopped(t, m)
	assertLog(t, &log,
		"diag handler_panicked int",
		"handler-after-panic int",
		"diag hook_panicked int",
		"hook-after-panic")
	assertNotActive(t)
}

func TestManagerHooksRunOnce(t *testing.T) {
	m := newInjectableManager(t, nil)
	var log callLog
	m.OnShutdown(func() { log.add("hook") })
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	// With no grace, the hook chain finishes and the manager stops.
	injectSignal(t, m, "term")
	waitStopped(t, m)
	assertLog(t, &log, "hook")
}

func TestManagerNoHooksStopsImmediately(t *testing.T) {
	m := newInjectableManager(t, nil)
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "int")
	waitStopped(t, m)
	assertNotActive(t)
}

func TestManagerHandleAndUnregister(t *testing.T) {
	m := newInjectableManager(t, nil)
	for _, id := range []string{"hup", "kill", "nope", "TERM", "SIGTERM"} {
		if _, err := m.Handle(id, func(string) {}); !errors.Is(err, ErrNotSubscribed) {
			t.Fatalf("Handle(%q) err = %v, want ErrNotSubscribed", id, err)
		}
	}
	if _, err := m.Handle("int", nil); err == nil {
		t.Fatal("Handle with a nil handler succeeded")
	}

	var log callLog
	removed, err := m.Handle("int", func(string) { log.add("removed") })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Handle("int", func(string) { log.add("kept") }); err != nil {
		t.Fatal(err)
	}
	removed.Unregister()
	removed.Unregister()
	var nilReg *Registration
	nilReg.Unregister()

	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "int")
	waitStopped(t, m)
	assertLog(t, &log, "kept")
}

func TestManagerStopBeforeStartIsSticky(t *testing.T) {
	m := NewManager(nil)
	m.OnShutdown(func() {})
	if _, err := m.Handle("term", func(string) {}); err != nil {
		t.Fatal(err)
	}
	// Construction and registration are inert.
	assertNotActive(t)
	if m.Stopped() {
		t.Fatal("a new manager reports stopped")
	}

	m.Stop()
	m.Stop()
	if !m.Stopped() {
		t.Fatal("Stopped() = false after Stop before Start")
	}
	waitClosed(t, m.done, "Wait after Stop before Start")
	m.Wait()
	if _, err := m.Start(); !errors.Is(err, ErrStopped) {
		t.Fatalf("Start after Stop err = %v, want ErrStopped", err)
	}
	assertNotActive(t)

	// The refused start claimed nothing: another manager can start.
	other := newInjectableManager(t, nil)
	if _, err := other.Start(); err != nil {
		t.Fatalf("Start of another manager: %v", err)
	}
}

func TestManagerStopIsIdempotent(t *testing.T) {
	m := newInjectableManager(t, nil)
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("second Start err = %v, want ErrAlreadyStarted", err)
	}
	m.Stop()
	m.Stop()
	waitStopped(t, m)
	m.Stop()
	m.Wait()
	if !m.Stopped() {
		t.Fatal("Stopped() = false after Stop")
	}
	if _, err := m.Start(); !errors.Is(err, ErrStopped) {
		t.Fatalf("Start after Stop err = %v, want ErrStopped", err)
	}
	assertNotActive(t)
}

func TestManagerAlreadyActive(t *testing.T) {
	first := newInjectableManager(t, nil)
	second := newInjectableManager(t, nil)
	if _, err := first.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Start(); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("second manager Start err = %v, want ErrAlreadyActive", err)
	}
	if second.Stopped() {
		t.Fatal("a refused Start stopped the manager")
	}
	first.Stop()
	waitStopped(t, first)
	assertNotActive(t)
	// Once the first manager released, the refused one can start.
	if _, err := second.Start(); err != nil {
		t.Fatalf("Start after the first manager stopped: %v", err)
	}
	second.Stop()
	waitStopped(t, second)
}

// A zero-value ManagerPolicy subscribes to nothing. os/signal.Notify with no
// signals would register for every signal, so Start must refuse it before
// taking process ownership (contract section 2.1).
func TestManagerZeroValuePolicyRefused(t *testing.T) {
	m := NewManager(&ManagerPolicy{})
	if _, err := m.Start(); !errors.Is(err, ErrEmptySubscriptions) {
		t.Fatalf("Start with a zero-value policy err = %v, want ErrEmptySubscriptions", err)
	}
	assertNotActive(t)
	if m.Stopped() {
		t.Fatal("a refused Start stopped the manager")
	}
	if _, err := m.Handle(managerTerm, func(string) {}); !errors.Is(err, ErrNotSubscribed) {
		t.Fatalf("Handle on a zero-value policy err = %v, want ErrNotSubscribed", err)
	}
}

func TestManagerStopFromHandlerDoesNotDeadlock(t *testing.T) {
	m := newInjectableManager(t, nil)
	var log callLog
	if _, err := m.Handle("term", func(string) {
		m.Stop()
		m.Wait()
		log.add("handler-returned")
	}); err != nil {
		t.Fatal(err)
	}
	m.OnShutdown(func() {
		m.Stop()
		log.add("hook")
	})
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "term")
	waitStopped(t, m)
	// The shutdown hook was queued before the stop, so it still runs.
	assertLog(t, &log, "handler-returned", "hook")
}

func TestManagerForceExitReportedWithoutAdapter(t *testing.T) {
	p := mustPolicy(t, []string{"int", "term"}, nil, GraceMs{Term: ms(0)})
	m := newInjectableManager(t, p)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	if _, err := m.Handle("term", func(s string) { log.add("handler %s", s) }); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "term")
	waitClosed(t, m.done, "listener_stopped")
	// Reported only: the process is still here and the listener released.
	if !m.Stopped() {
		t.Fatal("Stopped() = false after a force exit")
	}
	assertNotActive(t)
	waitClosed(t, m.workerDone, "callback goroutine exit")
	got := log.get()
	want := "diag force_exit_requested term 143 zero_grace"
	found := false
	for _, e := range got {
		found = found || e == want
	}
	if !found || len(got) != 2 {
		t.Fatalf("calls = %q, want the handler and %q", got, want)
	}
}

// A hook registered while the chain runs never runs (contract section 3),
// so a hook that re-registers itself cannot keep shutdown from completing.
func TestManagerLateHookNeverRuns(t *testing.T) {
	m := newInjectableManager(t, nil)
	var log callLog
	var late func()
	late = func() {
		log.add("late")
		m.OnShutdown(late)
	}
	m.OnShutdown(func() {
		log.add("hook")
		m.OnShutdown(late)
	})
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "term")
	waitStopped(t, m)
	if got := log.get(); len(got) != 1 || got[0] != "hook" {
		t.Fatalf("calls = %q, want only the hook registered before the chain", got)
	}
}

// An exit adapter that ends the dispatch goroutine with runtime.Goexit
// (recover cannot stop it) must still release the listener and the
// process-wide active flag.
func TestManagerGoexitAdapterStillReleases(t *testing.T) {
	p := mustPolicy(t, []string{"int", "term"}, nil, GraceMs{Term: ms(0)})
	m := newInjectableManager(t, p)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	m.SetExitAdapter(func(int) { runtime.Goexit() })
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "term")
	waitStopped(t, m)
	assertNotActive(t)
}

// A panicking exit adapter is reported and the release still follows.
func TestManagerPanickingAdapterReported(t *testing.T) {
	p := mustPolicy(t, []string{"int", "term"}, nil, GraceMs{Term: ms(0)})
	m := newInjectableManager(t, p)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	m.SetExitAdapter(func(int) { panic("adapter") })
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "term")
	waitStopped(t, m)
	assertNotActive(t)
	found := false
	for _, e := range log.get() {
		found = found || strings.HasPrefix(e, "diag exit_adapter_panicked")
	}
	if !found {
		t.Fatalf("calls = %q, want an exit_adapter_panicked diagnostic", log.get())
	}
}

func TestManagerExitAdapterReceivesCodeDuringBlockedHook(t *testing.T) {
	p := mustPolicy(t, []string{"int", "term"}, &DoubleTap{WindowMs: 60_000, ExitCode: 42}, GraceMs{})
	m := newInjectableManager(t, p)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	m.SetExitAdapter(func(code int) { log.add("adapter %d", code) })
	hookStarted := make(chan struct{})
	release := make(chan struct{})
	m.OnShutdown(func() {
		close(hookStarted)
		<-release
	})
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	injectSignal(t, m, "int")
	waitClosed(t, hookStarted, "the hook to block")
	// The blocked hook does not delay the second-int decision.
	injectSignal(t, m, "int")
	waitClosed(t, m.done, "listener_stopped")
	assertLog(t, &log, "diag force_exit_requested int 42 double_tap", "adapter 42")
	assertNotActive(t)
	close(release)
	waitClosed(t, m.workerDone, "callback goroutine exit")
}

func TestManagerGraceExpiresDuringBlockedHook(t *testing.T) {
	const graceMs = 50
	p := mustPolicy(t, []string{"int", "term"}, nil, GraceMs{Term: ms(graceMs)})
	m := newInjectableManager(t, p)
	var log callLog
	m.OnDiagnostic(log.diagnosticSink)
	codes := make(chan int, 1)
	m.SetExitAdapter(func(code int) { codes <- code })
	release := make(chan struct{})
	m.OnShutdown(func() { <-release })
	if _, err := m.Start(); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	injectSignal(t, m, "term")
	waitClosed(t, m.done, "listener_stopped after the grace")
	if elapsed := time.Since(begin); elapsed < graceMs*time.Millisecond {
		t.Fatalf("stopped after %v, before the %dms grace", elapsed, graceMs)
	}
	if code := <-codes; code != 143 {
		t.Fatalf("adapter code = %d, want 143", code)
	}
	assertLog(t, &log, "diag force_exit_requested term 143 grace_expired")
	close(release)
	waitClosed(t, m.workerDone, "callback goroutine exit")
}

func TestManagerProcessExitAdapterIsOptIn(t *testing.T) {
	m := NewManager(nil)
	if m.exitAdapter != nil {
		t.Fatal("a new manager has an exit adapter")
	}
	m.SetExitAdapter(ProcessExitAdapter)
	m.SetExitAdapter(nil)
	if m.exitAdapter != nil {
		t.Fatal("SetExitAdapter(nil) did not remove the adapter")
	}
}

func TestDiagnosticKindStrings(t *testing.T) {
	for k, want := range map[DiagnosticKind]string{
		DiagnosticHandlerPanicked:     "handler_panicked",
		DiagnosticHookPanicked:        "hook_panicked",
		DiagnosticForceExitRequested:  "force_exit_requested",
		DiagnosticExitAdapterPanicked: "exit_adapter_panicked",
		DiagnosticReduceFailed:        "reduce_failed",
	} {
		if got := k.String(); got != want {
			t.Fatalf("%d.String() = %q, want %q", k, got, want)
		}
	}
}

func TestManagerDeadlineTimerArithmetic(t *testing.T) {
	for _, c := range []struct {
		elapsed  time.Duration
		deadline uint64
		want     time.Duration
	}{
		{0, 0, 0},
		{1500 * time.Microsecond, 3, 1500 * time.Microsecond},
		{3 * time.Millisecond, 3, 0},
		{10 * time.Millisecond, 3, 0},
		{2 * time.Millisecond, 52, 50 * time.Millisecond},
	} {
		got := untilDeadline(c.elapsed, c.deadline)
		if got != c.want {
			t.Fatalf("untilDeadline(%v, %d) = %v, want %v", c.elapsed, c.deadline, got, c.want)
		}
		// When the timer fires, now_ms has reached the deadline.
		if c.deadline > elapsedMs(c.elapsed) && elapsedMs(c.elapsed+got) != c.deadline {
			t.Fatalf("now_ms at fire = %d, want %d", elapsedMs(c.elapsed+got), c.deadline)
		}
	}
	if elapsedMs(-time.Second) != 0 {
		t.Fatal("a negative elapsed time did not clamp to 0")
	}
}
