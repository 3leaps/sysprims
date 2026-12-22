// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package timeout_test

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestUnixLaunchChannel(t *testing.T) {
	// 1. Delivers identity + PGID/SessionID while child is still running;
	// receiver can cancel ctx immediately (e.g. persistence error) and trigger
	// bounded group cleanup. Channel stays open (caller-owned).
	t.Run("live_delivery_and_caller_cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch := make(chan timeout.UnixLaunchInfo, 1)
		cfg := timeout.DefaultTimeoutConfig()
		cfg.KillAfter = 100 * time.Millisecond
		cfg.UnixLaunch = ch

		done := make(chan struct{})
		var res *timeout.TimeoutResult
		var runErr error
		go func() {
			defer close(done)
			res, runErr = timeout.RunWithTimeoutContext(ctx, "sleep", []string{"10"}, 10*time.Second, cfg)
		}()

		select {
		case info := <-ch:
			if info.Identity.PID == 0 {
				t.Fatalf("expected non-zero PID in UnixLaunchInfo, got %+v", info)
			}
			if info.PGID != info.Identity.PID || info.SessionID != info.Identity.PID {
				t.Fatalf("expected structural PGID==SID==PID, got %+v", info)
			}
			// Simulate host persistence failure by canceling the run context.
			cancel()
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for UnixLaunchInfo while child was running")
		}

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("RunWithTimeoutContext did not terminate promptly after cancel")
		}
		if runErr != nil {
			t.Fatalf("unexpected error: %v", runErr)
		}
		if res == nil || !res.TimedOut() || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected timed_out + started, got %+v", res)
		}
		if res.Completion == nil || (res.Completion.Status != "empty" && res.Completion.Status != "unknown") {
			t.Fatalf("expected empty/unknown Completion, got %+v", res.Completion)
		}
		// Verify channel was NOT closed by sysprims and no second send occurred.
		select {
		case extra, ok := <-ch:
			t.Fatalf("expected caller-owned channel open with no second send, got extra=%+v ok=%v", extra, ok)
		default:
		}
	})

	// 2. Stalled observer (never reads ch) + writing child under timeout and cancellation:
	// timeout and bounded stdout capture proceed without blocking.
	t.Run("stalled_observer_writing_child_under_timeout", func(t *testing.T) {
		ch := make(chan timeout.UnixLaunchInfo, 1)
		cfg := timeout.DefaultTimeoutConfig()
		cfg.KillAfter = 80 * time.Millisecond
		cfg.MaxStdoutBytes = 4096
		cfg.UnixLaunch = ch

		start := time.Now()
		res, err := timeout.RunWithTimeout(
			"/bin/sh",
			[]string{"-c", "while true; do echo tick; sleep 0.05; done"},
			200*time.Millisecond,
			cfg,
		)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res == nil || !res.TimedOut() {
			t.Fatalf("expected timed_out, got %+v", res)
		}
		if elapsed > 3*time.Second {
			t.Fatalf("stalled observer delayed timeout: %v", elapsed)
		}
		if len(res.Stdout) == 0 {
			t.Fatal("expected captured stdout while observer never read")
		}
		select {
		case info := <-ch:
			if info.Identity.PID == 0 {
				t.Fatalf("expected non-zero PID in buffered launch info, got %+v", info)
			}
		default:
			t.Fatal("expected buffered launch info readable after exit")
		}
	})

	// 3. Fast exit delivers launch observation cleanly with non-zero StartTimeUnixMS
	// even when the child has already transitioned to an unreaped zombie.
	t.Run("fast_exit", func(t *testing.T) {
		for i := 0; i < 50; i++ {
			ch := make(chan timeout.UnixLaunchInfo, 1)
			cfg := timeout.DefaultTimeoutConfig()
			cfg.KillAfter = 0
			cfg.UnixLaunch = ch

			res, err := timeout.RunWithTimeout("/bin/sh", []string{"-c", "exit 3"}, 5*time.Second, cfg)
			if err != nil || res == nil || !res.Completed() {
				t.Fatalf("iter %d: fast exit failed: res=%+v err=%v", i, res, err)
			}
			select {
			case info := <-ch:
				if info.Identity.PID == 0 || info.PGID != info.Identity.PID || info.SessionID != info.Identity.PID {
					t.Fatalf("iter %d: unexpected fast-exit launch info: %+v", i, info)
				}
				if info.Identity.StartTimeUnixMS == 0 {
					t.Fatalf("iter %d: expected non-zero StartTimeUnixMS on fast exit, got %+v", i, info)
				}
				if res.Identity == nil || res.Identity.StartTimeUnixMS != info.Identity.StartTimeUnixMS {
					t.Fatalf("iter %d: expected res.Identity.StartTimeUnixMS=%d, got %+v", i, info.Identity.StartTimeUnixMS, res.Identity)
				}
			default:
				t.Fatalf("iter %d: expected launch info on fast exit", i)
			}
		}
	})

	// 4. Foreground mode refused BEFORE spawn with no send and channel left open.
	t.Run("foreground_refused_before_spawn", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "should_not_exist.txt")
		ch := make(chan timeout.UnixLaunchInfo, 1)
		cfg := timeout.DefaultTimeoutConfig()
		cfg.Grouping = timeout.Foreground
		cfg.UnixLaunch = ch

		res, err := timeout.RunWithTimeout("/bin/sh", []string{"-c", "echo ran > \"$1\"", "sh", marker}, 5*time.Second, cfg)
		if !syserror.IsCode(err, syserror.ErrNotSupported) {
			t.Fatalf("expected ErrNotSupported for Foreground+UnixLaunch, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted {
			t.Fatalf("expected ChildState=not_started, got %+v", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("child must not spawn when Foreground+UnixLaunch is refused")
		}
		select {
		case info, ok := <-ch:
			t.Fatalf("expected no send and channel open on refusal, got info=%+v ok=%v", info, ok)
		default:
		}
	})

	// 5. Unbuffered and already-full channels refused BEFORE spawn.
	t.Run("unbuffered_and_full_channel_refused_before_spawn", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "should_not_exist.txt")

		cfgUnbuf := timeout.DefaultTimeoutConfig()
		cfgUnbuf.UnixLaunch = make(chan timeout.UnixLaunchInfo)
		resU, errU := timeout.RunWithTimeout("/bin/sh", []string{"-c", "echo ran > \"$1\"", "sh", marker}, 5*time.Second, cfgUnbuf)
		if !syserror.IsCode(errU, syserror.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for unbuffered channel, got %v", errU)
		}
		if resU == nil || resU.ChildState != timeout.ChildStateNotStarted {
			t.Fatalf("expected not_started for unbuffered channel, got %+v", resU)
		}

		fullCh := make(chan timeout.UnixLaunchInfo, 1)
		fullCh <- timeout.UnixLaunchInfo{}
		cfgFull := timeout.DefaultTimeoutConfig()
		cfgFull.UnixLaunch = fullCh
		resF, errF := timeout.RunWithTimeout("/bin/sh", []string{"-c", "echo ran > \"$1\"", "sh", marker}, 5*time.Second, cfgFull)
		if !syserror.IsCode(errF, syserror.ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument for full channel, got %v", errF)
		}
		if resF == nil || resF.ChildState != timeout.ChildStateNotStarted {
			t.Fatalf("expected not_started for full channel, got %+v", resF)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("child must not spawn when UnixLaunch channel has no buffer space")
		}
	})

	// 6. TimeoutConfig remains JSON-serializable with default (nil) and populated UnixLaunch.
	t.Run("timeout_config_json_marshal_compatibility", func(t *testing.T) {
		defaultCfg := timeout.DefaultTimeoutConfig()
		defaultJSON, err := json.Marshal(defaultCfg)
		if err != nil {
			t.Fatalf("json.Marshal(DefaultTimeoutConfig()) failed: %v", err)
		}
		populatedCfg := timeout.DefaultTimeoutConfig()
		populatedCfg.UnixLaunch = make(chan timeout.UnixLaunchInfo, 1)
		populatedJSON, err := json.Marshal(populatedCfg)
		if err != nil {
			t.Fatalf("json.Marshal(TimeoutConfig{UnixLaunch: ch}) failed: %v", err)
		}
		if !bytes.Equal(defaultJSON, populatedJSON) {
			t.Fatalf("TimeoutConfig JSON differed with UnixLaunch populated:\ndefault:   %s\npopulated: %s", defaultJSON, populatedJSON)
		}
	})
}
