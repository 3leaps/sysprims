// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package signal

// Signal manager backend qualification on Unix (contract section 4, Go scope
// per section 3.4). Each scenario runs in a child process: the test binary
// re-executed with TestHelperProcess. The child raises signals only to its
// own pid; the parent signals nothing.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	ossignal "os/signal"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/3leaps/sysprims/catalog"
)

const (
	managerHelperEnv   = "SYSPRIMS_SIGNAL_MANAGER_HELPER"
	managerHelperLine  = "mgr:"
	managerHelperLimit = 30 * time.Second
)

func TestManagerUnixMapsEveryCatchableSignal(t *testing.T) {
	var all []string
	for _, s := range catalog.Signals() {
		got, ok := managerOSSignal(s.ID)
		if !s.Capabilities.Catchable {
			if ok {
				t.Fatalf("uncatchable %s maps to %v", s.ID, got)
			}
			continue
		}
		n, _ := s.Number(targetPlatform)
		if !ok || got != syscall.Signal(n) {
			t.Fatalf("%s maps to %v, %v; want %v", s.ID, got, ok, syscall.Signal(n))
		}
		all = append(all, s.ID)
	}

	// Every catchable id can be registered and released.
	m := newInjectableManager(t, mustPolicy(t, all, nil, GraceMs{}))
	ready, err := m.Start()
	if err != nil {
		t.Fatalf("Start with every catchable signal: %v", err)
	}
	if !reflect.DeepEqual(ready.Subscribed, all) {
		t.Fatalf("subscribed = %v, want %v", ready.Subscribed, all)
	}
	m.Stop()
	waitStopped(t, m)
	assertNotActive(t)
}

// TestHelperProcess is the child side of the scenarios below. It does
// nothing unless the scenario variable is set. A scenario that succeeds
// returns normally (the testing package forbids os.Exit(0) inside a test);
// any other result exits with its code.
func TestHelperProcess(t *testing.T) {
	scenario := os.Getenv(managerHelperEnv)
	if scenario == "" {
		return
	}
	if code := runManagerHelper(scenario); code != 0 {
		os.Exit(code)
	}
}

func say(args ...any) {
	fmt.Println(append([]any{managerHelperLine}, args...)...)
}

// raiseSelf sends sig to this process only.
func raiseSelf(sig syscall.Signal) {
	pid := os.Getpid()
	if pid <= 1 {
		panic("refusing to signal a pid <= 1")
	}
	if err := syscall.Kill(pid, sig); err != nil {
		panic(err)
	}
}

func waitTimeout(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

func runManagerHelper(scenario string) int {
	switch scenario {
	case "term":
		return helperRealTerm()
	case "double-int":
		return helperDoubleInt()
	case "stopped-no-receive":
		return helperStoppedNoReceive()
	case "default-restored":
		return helperDefaultRestored()
	default:
		say("unknown-scenario", scenario)
		return 2
	}
}

// helperRealTerm: a real SIGTERM runs the handler, then the hooks, then the
// manager stops.
func helperRealTerm() int {
	m := NewManager(nil)
	if _, err := m.Handle("term", func(s string) { say("handler", s) }); err != nil {
		say("handle-error", err)
		return 2
	}
	m.OnShutdown(func() { say("hook-1") })
	m.OnShutdown(func() { say("hook-2") })
	ready, err := m.Start()
	if err != nil {
		say("start-error", err)
		return 2
	}
	say("ready", strings.Join(ready.Subscribed, ","))
	raiseSelf(syscall.SIGTERM)
	if !waitTimeout(m.done) {
		say("timeout")
		return 3
	}
	say("stopped", m.Stopped(), managerActive.Load())
	return 0
}

// helperDoubleInt: a second SIGINT during a blocked hook forces an exit
// through a custom adapter.
func helperDoubleInt() int {
	p, err := NewManagerPolicy([]string{"int", "term"}, &DoubleTap{WindowMs: 60_000, ExitCode: 42}, GraceMs{})
	if err != nil {
		say("policy-error", err)
		return 2
	}
	m := NewManager(p)
	hookStarted := make(chan struct{})
	m.OnShutdown(func() {
		close(hookStarted)
		<-make(chan struct{}) // blocked hook
	})
	m.OnDiagnostic(func(d Diagnostic) { say("diag", d.Kind, d.Signal, d.Code, d.Reason) })
	m.SetExitAdapter(func(code int) {
		say("adapter", code)
		os.Exit(code)
	})
	if _, err := m.Start(); err != nil {
		say("start-error", err)
		return 2
	}
	say("ready")
	raiseSelf(syscall.SIGINT)
	if !waitTimeout(hookStarted) {
		say("timeout-hook")
		return 3
	}
	say("hook-blocked")
	raiseSelf(syscall.SIGINT)
	time.Sleep(10 * time.Second)
	say("not-exited")
	return 3
}

// helperStoppedNoReceive: after Stop the manager's channel no longer
// receives, and a Notify channel the test owns still does.
func helperStoppedNoReceive() int {
	own := make(chan os.Signal, 4)
	ossignal.Notify(own, syscall.SIGTERM)
	defer ossignal.Stop(own)

	var calls atomic.Int32
	m := NewManager(nil)
	if _, err := m.Handle("term", func(string) { calls.Add(1) }); err != nil {
		say("handle-error", err)
		return 2
	}
	if _, err := m.Start(); err != nil {
		say("start-error", err)
		return 2
	}
	m.Stop()
	if !waitTimeout(m.done) || !waitTimeout(m.workerDone) {
		say("timeout-stop")
		return 3
	}
	say("stopped", managerActive.Load())

	raiseSelf(syscall.SIGTERM)
	select {
	case s := <-own:
		say("own-received", s == syscall.SIGTERM)
	case <-time.After(10 * time.Second):
		say("own-timeout")
		return 3
	}
	// os/signal fans one delivery out to every registered channel; allow it
	// to finish before checking the manager's channel.
	time.Sleep(200 * time.Millisecond)
	say("manager-pending", len(m.sigCh), "handler-calls", calls.Load())
	return 0
}

// helperDefaultRestored: once the manager's channel is the only one and it is
// released, the Go runtime applies the default action again.
func helperDefaultRestored() int {
	m := NewManager(nil)
	if _, err := m.Start(); err != nil {
		say("start-error", err)
		return 2
	}
	m.Stop()
	if !waitTimeout(m.done) {
		say("timeout-stop")
		return 3
	}
	say("stopped")
	raiseSelf(syscall.SIGTERM)
	time.Sleep(10 * time.Second)
	say("survived")
	return 0
}

// managerChild is the result of one child scenario.
type managerChild struct {
	lines []string // helper lines, prefix removed
	raw   string   // full combined output, for failure messages
	state *os.ProcessState
}

// runManagerChild runs one scenario in a re-executed test binary.
func runManagerChild(t *testing.T, scenario string) managerChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), managerHelperLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), managerHelperEnv+"="+scenario)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Fatalf("run child %s: %v\n%s", scenario, err, out.String())
	}
	if ctx.Err() != nil {
		t.Fatalf("child %s timed out\n%s", scenario, out.String())
	}
	var lines []string
	for _, line := range strings.Split(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, managerHelperLine+" "); ok {
			lines = append(lines, rest)
		}
	}
	return managerChild{lines: lines, raw: out.String(), state: cmd.ProcessState}
}

func (c managerChild) assertExitCode(t *testing.T, want int) {
	t.Helper()
	if got := c.state.ExitCode(); got != want {
		t.Fatalf("child exit code = %d, want %d\n%s", got, want, c.raw)
	}
}

func (c managerChild) assertLines(t *testing.T, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(c.lines, want) {
		t.Fatalf("child lines:\n got %q\nwant %q\n%s", c.lines, want, c.raw)
	}
}

func TestManagerChildRealTermRunsHandlerThenHooks(t *testing.T) {
	c := runManagerChild(t, "term")
	c.assertExitCode(t, 0)
	c.assertLines(t, "ready int,term", "handler term", "hook-2", "hook-1", "stopped true false")
}

func TestManagerChildDoubleIntForcesExitThroughAdapter(t *testing.T) {
	c := runManagerChild(t, "double-int")
	c.assertExitCode(t, 42)
	c.assertLines(t, "ready", "hook-blocked", "diag force_exit_requested int 42 double_tap", "adapter 42")
}

func TestManagerChildStoppedManagerNoLongerReceives(t *testing.T) {
	c := runManagerChild(t, "stopped-no-receive")
	c.assertExitCode(t, 0)
	c.assertLines(t, "stopped false", "own-received true", "manager-pending 0 handler-calls 0")
}

func TestManagerChildDefaultActionAfterRelease(t *testing.T) {
	c := runManagerChild(t, "default-restored")
	ws, ok := c.state.Sys().(syscall.WaitStatus)
	if !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Fatalf("child state = %v, want terminated by SIGTERM\n%s", c.state, c.raw)
	}
	c.assertLines(t, "stopped")
}
