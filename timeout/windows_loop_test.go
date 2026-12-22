// SPDX-License-Identifier: MIT OR Apache-2.0

package timeout_test

import (
	"context"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/3leaps/sysprims/syserror"
	"github.com/3leaps/sysprims/timeout"
)

func TestWindowsContainedLoopSingleOwnerFaultControl(t *testing.T) {
	sampleID := timeout.ContainmentIdentity{
		PID:             4242,
		StartTimeUnixMS: 1700000000000,
		ExePath:         `C:\Windows\System32\cmd.exe`,
	}

	// 1. Never-signaled process wait: cleanup budget expires -> bounded return,
	// non-nil error, unknown completion (downgraded from optimistic empty),
	// no pending wait on close, no stranded goroutines, and exactly one close
	// per owned handle.
	t.Run("never_signaled_process_wait", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()
		var waitActive atomic.Bool
		var jobCloses atomic.Int32
		var procCloses atomic.Int32
		var termProcCalled atomic.Bool
		var events []string

		start := time.Now()
		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			25*time.Millisecond,
			40*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess: func(ms uint32) (timeout.WinWaitOutcomeForTest, error) {
					if procCloses.Load() > 0 {
						t.Error("WaitProcess called after process handle closed")
					}
					waitActive.Store(true)
					time.Sleep(time.Duration(ms) * time.Millisecond)
					waitActive.Store(false)
					return timeout.WinWaitTimeoutForTest, nil
				},
				GetExitCode: func() (uint32, error) {
					t.Error("GetExitCode must not be called when process never signaled")
					return 0, nil
				},
				TerminateJob: func() error {
					events = append(events, "terminate_job")
					return nil
				},
				ObserveJob: func() timeout.ContainmentCompletion {
					if jobCloses.Load() > 0 {
						t.Error("ObserveJob called after Job handle closed")
					}
					events = append(events, "observe_job")
					return timeout.ContainmentCompletion{
						Status:      "empty",
						Observation: timeout.ObservationWindowsJobProcessIDList,
					}
				},
				CloseJob: func() error {
					events = append(events, "close_job")
					jobCloses.Add(1)
					return nil
				},
				TerminateProcess: func() error {
					if procCloses.Load() > 0 {
						t.Error("TerminateProcess called after process handle closed")
					}
					termProcCalled.Store(true)
					events = append(events, "terminate_proc")
					return nil
				},
				CloseProcess: func() error {
					if waitActive.Load() {
						t.Error("CloseProcess called while WaitProcess is active (Win32 UB)")
					}
					events = append(events, "close_proc")
					procCloses.Add(1)
					return nil
				},
			},
		)
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("never-signaled loop exceeded bounded duration: %v", elapsed)
		}
		if err == nil {
			t.Fatal("expected error when cleanup budget is exhausted without process exit")
		}
		if res == nil || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected ChildState=started, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID != sampleID.PID {
			t.Fatalf("expected preserved Identity, got %+v", res.Identity)
		}
		if res.Completion == nil || res.Completion.Status != "unknown" {
			t.Fatalf("expected unknown completion on exhausted budget, got %+v", res.Completion)
		}
		if !termProcCalled.Load() {
			t.Fatal("expected TerminateProcess fallback on exhausted budget")
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
		if !slices.Equal(events, []string{"terminate_job", "observe_job", "close_job", "terminate_proc", "close_proc"}) {
			t.Fatalf("unexpected event order: %v", events)
		}
		if after := runtime.NumGoroutine(); after > beforeGoroutines {
			t.Fatalf("stranded waiter goroutine detected: before=%d after=%d", beforeGoroutines, after)
		}
	})

	// 2. TerminateJobObject failure: closeJob runs BEFORE polling process exit,
	// distinct from closeProcess; closing the Job kills the child -> bounded
	// timed_out return with ReliabilityGuaranteed, unknown completion, and
	// exactly one close per owned handle.
	t.Run("terminate_job_failure_closes_job_before_wait", func(t *testing.T) {
		beforeGoroutines := runtime.NumGoroutine()
		var jobClosed atomic.Bool
		var jobCloses atomic.Int32
		var procCloses atomic.Int32
		var waitActive atomic.Bool
		var events []string

		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			20*time.Millisecond,
			200*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess: func(ms uint32) (timeout.WinWaitOutcomeForTest, error) {
					if procCloses.Load() > 0 {
						t.Error("WaitProcess called after CloseProcess")
					}
					waitActive.Store(true)
					defer waitActive.Store(false)
					if jobClosed.Load() {
						events = append(events, "wait_signaled_after_job_close")
						return timeout.WinWaitSignaledForTest, nil
					}
					time.Sleep(time.Duration(ms) * time.Millisecond)
					return timeout.WinWaitTimeoutForTest, nil
				},
				GetExitCode: func() (uint32, error) { return 0, nil },
				TerminateJob: func() error {
					events = append(events, "terminate_job_err")
					return syserror.System("injected TerminateJobObject failure", 5)
				},
				ObserveJob: func() timeout.ContainmentCompletion {
					t.Error("ObserveJob must not be called after TerminateJobObject failure closed Job")
					return timeout.ContainmentCompletion{Status: "empty"}
				},
				CloseJob: func() error {
					events = append(events, "close_job")
					jobClosed.Store(true)
					jobCloses.Add(1)
					return nil
				},
				TerminateProcess: func() error {
					t.Error("TerminateProcess should not run when CloseJob unblocked exit")
					return nil
				},
				CloseProcess: func() error {
					if waitActive.Load() {
						t.Error("CloseProcess called while WaitProcess active")
					}
					events = append(events, "close_proc")
					procCloses.Add(1)
					return nil
				},
			},
		)
		if err != nil {
			t.Fatalf("unexpected error when CloseJob fallback unblocked exit: %v", err)
		}
		if res == nil || !res.TimedOut() {
			t.Fatalf("expected timed_out result, got %+v", res)
		}
		if res.TreeKillReliability == nil || *res.TreeKillReliability != timeout.ReliabilityGuaranteed {
			t.Fatalf("expected ReliabilityGuaranteed, got %+v", res.TreeKillReliability)
		}
		if res.Completion == nil || res.Completion.Status != "unknown" {
			t.Fatalf("expected unknown completion after TerminateJobObject failure, got %+v", res.Completion)
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
		if !slices.Equal(events, []string{"terminate_job_err", "close_job", "wait_signaled_after_job_close", "close_proc"}) {
			t.Fatalf("unexpected event order: %v", events)
		}
		if after := runtime.NumGoroutine(); after > beforeGoroutines {
			t.Fatalf("stranded waiter goroutine detected: before=%d after=%d", beforeGoroutines, after)
		}
	})

	// 3. Delayed GetExitCodeProcess read: CloseProcess MUST wait until
	// GetExitCodeProcess finishes, and exactly one close per owned handle runs.
	t.Run("delayed_exit_code_read_finishes_before_close", func(t *testing.T) {
		var exitCodeActive atomic.Bool
		var jobCloses atomic.Int32
		var procCloses atomic.Int32
		var events []string

		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			5*time.Second,
			200*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess: func(uint32) (timeout.WinWaitOutcomeForTest, error) {
					events = append(events, "wait_signaled")
					return timeout.WinWaitSignaledForTest, nil
				},
				GetExitCode: func() (uint32, error) {
					if procCloses.Load() > 0 {
						t.Error("GetExitCode called after CloseProcess")
					}
					exitCodeActive.Store(true)
					time.Sleep(30 * time.Millisecond)
					events = append(events, "exit_code_read")
					exitCodeActive.Store(false)
					return 42, nil
				},
				TerminateJob: func() error {
					events = append(events, "terminate_job")
					return nil
				},
				ObserveJob: func() timeout.ContainmentCompletion {
					events = append(events, "observe_job")
					zero := uint32(0)
					return timeout.ContainmentCompletion{
						Status:        "empty",
						Observation:   timeout.ObservationWindowsJobProcessIDList,
						ObservedCount: &zero,
					}
				},
				CloseJob: func() error {
					events = append(events, "close_job")
					jobCloses.Add(1)
					return nil
				},
				CloseProcess: func() error {
					if exitCodeActive.Load() {
						t.Error("CloseProcess called while GetExitCodeProcess active")
					}
					events = append(events, "close_proc")
					procCloses.Add(1)
					return nil
				},
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res == nil || !res.Completed() || res.ExitCode == nil || *res.ExitCode != 42 {
			t.Fatalf("expected completed exit code 42, got %+v", res)
		}
		if res.Completion == nil || res.Completion.Status != "empty" {
			t.Fatalf("expected Completion=empty, got %+v", res.Completion)
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
		if !slices.Equal(events, []string{"wait_signaled", "exit_code_read", "terminate_job", "observe_job", "close_job", "close_proc"}) {
			t.Fatalf("unexpected event order: %v", events)
		}
	})

	// 4. GetExitCodeProcess failure still cleans up Job, preserves ChildState=started
	// + Identity + Completion, and closes both handles once.
	t.Run("exit_code_error_preserves_started_and_completion", func(t *testing.T) {
		var jobCloses atomic.Int32
		var procCloses atomic.Int32

		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			5*time.Second,
			200*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess: func(uint32) (timeout.WinWaitOutcomeForTest, error) {
					return timeout.WinWaitSignaledForTest, nil
				},
				GetExitCode: func() (uint32, error) {
					return 0, syserror.System("injected GetExitCodeProcess failure", 6)
				},
				TerminateJob: func() error { return nil },
				ObserveJob: func() timeout.ContainmentCompletion {
					zero := uint32(0)
					return timeout.ContainmentCompletion{
						Status:        "empty",
						Observation:   timeout.ObservationWindowsJobProcessIDList,
						ObservedCount: &zero,
					}
				},
				CloseJob: func() error {
					jobCloses.Add(1)
					return nil
				},
				CloseProcess: func() error {
					procCloses.Add(1)
					return nil
				},
			},
		)
		if !syserror.IsCode(err, syserror.ErrSystem) {
			t.Fatalf("expected ErrSystem, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("expected ChildState=started, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID != sampleID.PID {
			t.Fatalf("expected preserved Identity, got %+v", res.Identity)
		}
		if res.Completion == nil || res.Completion.Status != "empty" {
			t.Fatalf("expected preserved Completion=empty, got %+v", res.Completion)
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
	})

	// 5. Exhausted cleanup budget with positively observed survivors preserves "remaining".
	t.Run("exhausted_budget_preserves_positive_remaining", func(t *testing.T) {
		var jobCloses atomic.Int32
		var procCloses atomic.Int32
		one := uint32(1)
		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			20*time.Millisecond,
			30*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess: func(ms uint32) (timeout.WinWaitOutcomeForTest, error) {
					time.Sleep(time.Duration(ms) * time.Millisecond)
					return timeout.WinWaitTimeoutForTest, nil
				},
				GetExitCode:  func() (uint32, error) { return 0, nil },
				TerminateJob: func() error { return nil },
				ObserveJob: func() timeout.ContainmentCompletion {
					return timeout.ContainmentCompletion{
						Status:        "remaining",
						Observation:   timeout.ObservationWindowsJobProcessIDList,
						ObservedCount: &one,
						SurvivorPIDs:  []uint32{9999},
					}
				},
				CloseJob:         func() error { jobCloses.Add(1); return nil },
				TerminateProcess: func() error { return nil },
				CloseProcess:     func() error { procCloses.Add(1); return nil },
			},
		)
		if err == nil {
			t.Fatal("expected error on exhausted cleanup budget")
		}
		if res == nil || res.Completion == nil || res.Completion.Status != "remaining" {
			t.Fatalf("expected positive remaining observation preserved, got %+v", res)
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
	})

	// 6. High-bit Windows DWORD exit code (e.g. 0x80000001) is preserved directly
	// as int(exitCode) without int32 sign-extension, matching Go's ProcessState.ExitCode().
	t.Run("high_bit_exit_code_preserved", func(t *testing.T) {
		const rawCode uint32 = 0x80000001
		var jobCloses atomic.Int32
		var procCloses atomic.Int32
		res, err := timeout.RunWindowsContainedLoopForTest(
			context.Background(),
			5*time.Second,
			200*time.Millisecond,
			timeout.DefaultTimeoutConfig(),
			sampleID,
			timeout.WindowsContainedLoopOpsForTest{
				WaitProcess:  func(uint32) (timeout.WinWaitOutcomeForTest, error) { return timeout.WinWaitSignaledForTest, nil },
				GetExitCode:  func() (uint32, error) { return rawCode, nil },
				TerminateJob: func() error { return nil },
				ObserveJob: func() timeout.ContainmentCompletion {
					zero := uint32(0)
					return timeout.ContainmentCompletion{
						Status:        "empty",
						Observation:   timeout.ObservationWindowsJobProcessIDList,
						ObservedCount: &zero,
					}
				},
				CloseJob:     func() error { jobCloses.Add(1); return nil },
				CloseProcess: func() error { procCloses.Add(1); return nil },
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res == nil || !res.Completed() || res.ExitCode == nil {
			t.Fatalf("expected completed result with ExitCode, got %+v", res)
		}
		want := int(rawCode)
		if *res.ExitCode != want {
			t.Fatalf("ExitCode = %d, want %d (0x%x)", *res.ExitCode, want, rawCode)
		}
		if jobCloses.Load() != 1 || procCloses.Load() != 1 {
			t.Fatalf("expected exactly 1 close per handle: job=%d proc=%d", jobCloses.Load(), procCloses.Load())
		}
	})
}
