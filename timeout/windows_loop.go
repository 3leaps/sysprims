// SPDX-License-Identifier: MIT OR Apache-2.0

// Platform-independent single-owner finite-wait and Job cleanup state machine
// for Windows GroupByDefault execution.
//
// Kept platform-independent so unit and fault-control tests execute on macOS,
// Linux, and Windows without requiring a Windows runtime, while the Win32
// syscall adapters live in timeout_windows.go.

package timeout

import (
	"context"
	"time"

	"github.com/3leaps/sysprims/syserror"
)

type winWaitOutcome int

const (
	winWaitSignaled winWaitOutcome = iota
	winWaitTimeout
	winWaitError
)

type windowsContainedLoopOps struct {
	waitProcess      func(timeoutMS uint32) (winWaitOutcome, error)
	getExitCode      func() (uint32, error)
	terminateJob     func() error
	observeJob       func() ContainmentCompletion
	closeJob         func() error
	terminateProcess func() error
	closeProcess     func() error
}

func pollWindowsProcessExitFinite(waitProcess func(uint32) (winWaitOutcome, error), budget time.Duration) bool {
	if budget <= 0 {
		ev, err := waitProcess(0)
		return err == nil && ev == winWaitSignaled
	}
	deadline := time.Now().Add(budget)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			ev, err := waitProcess(0)
			return err == nil && ev == winWaitSignaled
		}
		slice := pollInterval
		if rem < slice {
			slice = rem
		}
		ms := uint32(slice.Milliseconds()) // #nosec G115 -- slice capped by pollInterval (10ms)
		if ms == 0 {
			ms = 1
		}
		ev, err := waitProcess(ms)
		if err != nil {
			return false
		}
		if ev == winWaitSignaled {
			return true
		}
		if ev != winWaitTimeout {
			return false
		}
	}
}

func cleanupWindowsContainedOnTerminate(
	killTimeout time.Duration,
	ops windowsContainedLoopOps,
	closeJobOnce func() error,
	closeProcOnce func() error,
) (ContainmentCompletion, bool) {
	if killTimeout <= 0 {
		killTimeout = 2 * time.Second
	}
	fallbackWait := killTimeout
	if fallbackWait > 500*time.Millisecond {
		fallbackWait = 500 * time.Millisecond
	}

	if err := ops.terminateJob(); err != nil {
		// TerminateJobObject failed: close the KILL_ON_JOB_CLOSE Job handle
		// immediately BEFORE polling process exit so the kernel close fallback
		// can terminate the tree. Closing the Job handle is distinct from
		// closing the process handle.
		_ = closeJobOnce()
		exited := pollWindowsProcessExitFinite(ops.waitProcess, killTimeout)
		if !exited && ops.terminateProcess != nil {
			_ = ops.terminateProcess()
			exited = pollWindowsProcessExitFinite(ops.waitProcess, fallbackWait)
		}
		_ = closeProcOnce()
		return unknownCompletion(ObservationWindowsJobProcessIDList), exited
	}

	exited := pollWindowsProcessExitFinite(ops.waitProcess, killTimeout)
	comp := ops.observeJob()
	_ = closeJobOnce()
	if !exited {
		exited = pollWindowsProcessExitFinite(ops.waitProcess, fallbackWait)
		if !exited && ops.terminateProcess != nil {
			_ = ops.terminateProcess()
			exited = pollWindowsProcessExitFinite(ops.waitProcess, fallbackWait)
		}
		// Never report an optimistic "empty" when the leader had not yet exited
		// before close fallback. Preserve explicit "remaining" observations.
		if comp.Status == "empty" {
			comp = unknownCompletion(ObservationWindowsJobProcessIDList)
		}
	}
	_ = closeProcOnce()
	return comp, exited
}

// runWindowsContainedLoop drives a resumed Windows contained process to
// completion or timeout in a single owning goroutine using finite waits.
//
// Invariants enforced by this loop:
//   - Exactly one handle owner: closeProcess never runs while waitProcess or
//     getExitCode is pending (avoiding Win32 CloseHandle-during-wait UB).
//   - Job handle close is distinct from process handle close.
//   - Both owned handles (job and process) are closed at most once and exactly
//     once before returning.
//   - Exhausted cleanup budget surfaces an error and unknown completion unless
//     positively observed as remaining.
func runWindowsContainedLoop(
	ctx context.Context,
	timeout time.Duration,
	killTimeout time.Duration,
	config TimeoutConfig,
	id ContainmentIdentity,
	pipes *boundedPipes,
	ops windowsContainedLoopOps,
) (*TimeoutResult, error) {
	idCopy := id
	jobClosed := false
	procClosed := false

	closeJobOnce := func() error {
		if jobClosed {
			return nil
		}
		jobClosed = true
		if ops.closeJob != nil {
			return ops.closeJob()
		}
		return nil
	}
	closeProcOnce := func() error {
		if procClosed {
			return nil
		}
		procClosed = true
		if ops.closeProcess != nil {
			return ops.closeProcess()
		}
		return nil
	}
	defer func() {
		_ = closeJobOnce()
		_ = closeProcOnce()
	}()

	deadline := time.Now().Add(timeout)
	for {
		if ctx != nil && ctx.Err() != nil {
			break
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		slice := pollInterval
		if rem < slice {
			slice = rem
		}
		ms := uint32(slice.Milliseconds()) // #nosec G115 -- slice capped by pollInterval (10ms)
		if ms == 0 {
			ms = 1
		}

		ev, waitErr := ops.waitProcess(ms)
		if ev == winWaitSignaled && waitErr == nil {
			// Read exit code BEFORE closing the process handle.
			exitCode, codeErr := ops.getExitCode()
			var comp ContainmentCompletion
			if tErr := ops.terminateJob(); tErr != nil {
				_ = closeJobOnce()
				comp = unknownCompletion(ObservationWindowsJobProcessIDList)
			} else {
				comp = ops.observeJob()
				_ = closeJobOnce()
			}
			_ = closeProcOnce()

			if codeErr != nil {
				pipes.abortCollectors()
				return &TimeoutResult{
					ChildState: ChildStateStarted,
					Identity:   &idCopy,
					Completion: &comp,
				}, codeErr
			}

			code := int(exitCode) // Match Go stdlib ProcessState.ExitCode() on Windows (preserve DWORD without sign-extension)
			res := &TimeoutResult{
				SchemaID:   TimeoutResultSchemaID,
				Status:     "completed",
				ExitCode:   &code,
				ChildState: ChildStateStarted,
				Identity:   &idCopy,
				Completion: &comp,
			}
			pipes.drainInto(res, config.PipeDrainTimeout)
			return res, nil
		}

		if ev == winWaitError || waitErr != nil {
			comp, _ := cleanupWindowsContainedOnTerminate(killTimeout, ops, closeJobOnce, closeProcOnce)
			pipes.abortCollectors()
			if waitErr == nil {
				waitErr = syserror.System("WaitForSingleObject failed", 0)
			}
			return &TimeoutResult{
				ChildState: ChildStateStarted,
				Identity:   &idCopy,
				Completion: &comp,
			}, waitErr
		}
	}

	// Execution timeout elapsed or caller context canceled.
	comp, exited := cleanupWindowsContainedOnTerminate(killTimeout, ops, closeJobOnce, closeProcOnce)
	if !exited {
		pipes.abortCollectors()
		return &TimeoutResult{
			ChildState: ChildStateStarted,
			Identity:   &idCopy,
			Completion: &comp,
		}, syserror.System("timed out waiting for contained Windows child to exit after Job termination", 0)
	}

	sigSent := config.Signal
	escalated := false
	rel := ReliabilityGuaranteed
	res := &TimeoutResult{
		SchemaID:            TimeoutResultSchemaID,
		Status:              "timed_out",
		SignalSent:          &sigSent,
		Escalated:           &escalated,
		TreeKillReliability: &rel,
		ChildState:          ChildStateStarted,
		Identity:            &idCopy,
		Completion:          &comp,
	}
	pipes.drainInto(res, config.PipeDrainTimeout)
	return res, nil
}
