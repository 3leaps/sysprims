// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package signal

// Signal manager backend checks on Windows (contract section 3.3). Go on
// Windows receives int (os.Interrupt: Ctrl+C and Ctrl+Break) and term
// (syscall.SIGTERM: close, logoff and shutdown) only. No console event is
// generated: that would reach every process attached to the console.

import (
	"errors"
	"os"
	"reflect"
	"syscall"
	"testing"
)

func TestManagerWindowsMapping(t *testing.T) {
	if s, ok := managerOSSignal("int"); !ok || s != os.Interrupt {
		t.Fatalf("int maps to %v, %v; want os.Interrupt", s, ok)
	}
	if s, ok := managerOSSignal("term"); !ok || s != syscall.SIGTERM {
		t.Fatalf("term maps to %v, %v; want SIGTERM", s, ok)
	}
	for _, id := range []string{"quit", "hup", "usr1", "usr2", "pipe", "alrm", "kill"} {
		if s, ok := managerOSSignal(id); ok {
			t.Fatalf("%s maps to %v on Windows, want unsupported", id, s)
		}
	}
}

func TestManagerWindowsStartStop(t *testing.T) {
	m := NewManager(nil)
	ready, err := m.Start()
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !reflect.DeepEqual(ready.Subscribed, []string{"int", "term"}) || len(ready.Skipped) != 0 {
		t.Fatalf("readiness = %+v, want subscribed [int term]", ready)
	}
	m.Stop()
	waitStopped(t, m)
	m.Stop()
	if !m.Stopped() {
		t.Fatal("Stopped() = false after Stop")
	}
	assertNotActive(t)
}

func TestManagerWindowsRefusesUnsupportedSignals(t *testing.T) {
	for _, id := range []string{"quit", "hup", "usr1", "usr2", "pipe", "alrm"} {
		m := NewManager(mustPolicy(t, []string{"int", "term", id}, nil, GraceMs{}))
		if _, err := m.Start(); !errors.Is(err, ErrUnsupportedSignal) {
			t.Fatalf("Start subscribing %s err = %v, want ErrUnsupportedSignal", id, err)
		}
		if m.Stopped() {
			t.Fatalf("a refused Start (%s) stopped the manager", id)
		}
		// The refused start registered nothing and claimed nothing.
		assertNotActive(t)
	}
	m := NewManager(nil)
	if _, err := m.Start(); err != nil {
		t.Fatalf("Start after refused starts: %v", err)
	}
	m.Stop()
	waitStopped(t, m)
}
