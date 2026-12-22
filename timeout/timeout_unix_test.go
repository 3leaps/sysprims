// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package timeout_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/3leaps/sysprims/syserror"
	"github.com/3leaps/sysprims/timeout"
)

func TestContainedBoundedWaitDuringTerminate(t *testing.T) {
	h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv:           longSleepArgv(),
		GraceTimeoutMS: uint64Ptr(800),
		KillTimeoutMS:  uint64Ptr(200),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	done := make(chan error, 1)
	go func() { _, err := h.Terminate(); done <- err }()
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	result, waitErr := h.Wait(10 * time.Millisecond)
	elapsed := time.Since(started)
	termErr := <-done
	if termErr != nil {
		t.Fatal(termErr)
	}
	if waitErr != nil || result.HandleState != "active" || result.LeaderStatus != "running" {
		t.Fatalf("wait: %+v %v", result, waitErr)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("10ms wait took %v", elapsed)
	}
}

func TestUnixRunWithTimeoutPostSpawnErrorPreservesStartupAndCompletion(t *testing.T) {
	// 1. Child starts, writes a startup marker, and exits before
	// verifyOwnedChildSlot fails during validateBeforeSignal with
	// "owned child reap capability is unavailable". RunWithTimeout must return a
	// non-nil result with ChildState=started, Identity, and Completion.
	t.Run("startup_marker_then_validate_slot_error", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.txt")

		calls := 0
		timeout.SetUnixVerifyOwnedChildSlotForTest(func(pid uint32) (bool, error) {
			calls++
			if calls == 1 {
				// First call is inside newUnixContainmentGuard right after spawn.
				return false, nil
			}
			// Subsequent calls (inside validateBeforeSignal after child exits) fail.
			return false, syserror.InvalidArgument("owned child reap capability is unavailable; refusing guaranteed containment")
		})
		t.Cleanup(func() { timeout.SetUnixVerifyOwnedChildSlotForTest(nil) })

		res, err := timeout.RunWithTimeout(
			"/bin/sh",
			[]string{"-c", "echo started > \"$1\"", "sh", marker},
			5*time.Second,
			timeout.DefaultTimeoutConfig(),
		)
		if _, statErr := os.Stat(marker); statErr != nil {
			t.Fatalf("expected child startup marker to exist: %v", statErr)
		}
		if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument from verifyOwnedChildSlot fault, got %v", err)
		}
		if res == nil {
			t.Fatal("expected non-nil TimeoutResult on post-spawn error")
		}
		if res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("ChildState = %q, want %q", res.ChildState, timeout.ChildStateStarted)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("expected non-nil Identity with PID > 0, got %+v", res.Identity)
		}
		if res.Completion == nil {
			t.Fatal("expected non-nil Completion on post-spawn GroupByDefault error")
		}
		if res.Completion.Status != "empty" && res.Completion.Status != "unknown" {
			t.Fatalf("unexpected Completion status: %+v", res.Completion)
		}
	})

	// 1b. Immediate post-spawn guard construction failure still surfaces ChildState=started + Completion.
	t.Run("guard_init_error_preserves_started_and_completion", func(t *testing.T) {
		timeout.SetUnixVerifyOwnedChildSlotForTest(func(uint32) (bool, error) {
			return false, syserror.InvalidArgument("owned child reap capability is unavailable; refusing guaranteed containment")
		})
		t.Cleanup(func() { timeout.SetUnixVerifyOwnedChildSlotForTest(nil) })

		res, err := timeout.RunWithTimeout(
			"/bin/sh",
			[]string{"-c", "exit 0"},
			5*time.Second,
			timeout.DefaultTimeoutConfig(),
		)
		if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected ChildState=started, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("expected non-nil Identity, got %+v", res.Identity)
		}
		if res.Completion == nil || (res.Completion.Status != "empty" && res.Completion.Status != "unknown") {
			t.Fatalf("unexpected Completion: %+v", res.Completion)
		}
	})

	// 2. Reap fails AFTER observeContainmentCompletion already observed "empty":
	// RunWithTimeout must preserve that observed completion rather than discarding it.
	t.Run("reap_error_preserves_observed_completion", func(t *testing.T) {
		var observedCalled bool
		timeout.SetUnixObserveCompletionForTest(func(uint32, uint32) timeout.ContainmentCompletion {
			observedCalled = true
			zero := uint32(0)
			return timeout.ContainmentCompletion{
				Status:        "empty",
				Observation:   timeout.ObservationLinuxProcfsProcessGroup,
				ObservedCount: &zero,
			}
		})
		timeout.SetUnixReapContainedChildForTest(func() error {
			return syserror.System("injected reap failure", 10)
		})
		t.Cleanup(func() {
			timeout.SetUnixReapContainedChildForTest(nil)
			timeout.SetUnixObserveCompletionForTest(nil)
		})

		res, err := timeout.RunWithTimeout(
			"/bin/sh",
			[]string{"-c", "exit 0"},
			5*time.Second,
			timeout.DefaultTimeoutConfig(),
		)
		if !syserror.IsCode(err, syserror.ErrSystem) {
			t.Fatalf("expected ErrSystem from injected reap failure, got %v", err)
		}
		if !observedCalled {
			t.Fatal("expected observeContainmentCompletion to run before reap failure")
		}
		if res == nil || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected ChildState=started, got %+v", res)
		}
		if res.Completion == nil || res.Completion.Status != "empty" {
			t.Fatalf("expected preserved Completion=empty on reap error, got %+v", res.Completion)
		}
	})

	// 3. Observation returns "unknown" during a post-spawn error: explicit unknown
	// outcome must be surfaced rather than nil.
	t.Run("post_spawn_error_surfaces_unknown_observation", func(t *testing.T) {
		timeout.SetUnixObserveCompletionForTest(func(uint32, uint32) timeout.ContainmentCompletion {
			return timeout.ContainmentCompletion{
				Status:      "unknown",
				Observation: timeout.ObservationLinuxProcfsProcessGroup,
			}
		})
		timeout.SetUnixReapContainedChildForTest(func() error {
			return syserror.System("injected reap failure", 10)
		})
		t.Cleanup(func() {
			timeout.SetUnixReapContainedChildForTest(nil)
			timeout.SetUnixObserveCompletionForTest(nil)
		})

		res, err := timeout.RunWithTimeout(
			"/bin/sh",
			[]string{"-c", "exit 0"},
			5*time.Second,
			timeout.DefaultTimeoutConfig(),
		)
		if err == nil {
			t.Fatal("expected reap error")
		}
		if res == nil || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected ChildState=started, got %+v", res)
		}
		if res.Completion == nil || res.Completion.Status != "unknown" {
			t.Fatalf("expected explicit Completion=unknown on observation failure, got %+v", res.Completion)
		}
	})
}
