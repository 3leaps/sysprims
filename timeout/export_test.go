// SPDX-License-Identifier: MIT OR Apache-2.0

package timeout

import (
	"context"
	"runtime"
	"time"
)

// SetNativeCloseForTest overrides the low-level close hook in tests.
func SetNativeCloseForTest(fn func(uint64) error) {
	if fn == nil {
		nativeCloseFn.Store((func(uint64) error)(nil))
		return
	}
	nativeCloseFn.Store(fn)
}

// SetSnapshotHookForTest installs a pre-snapshot callback in tests.
func SetSnapshotHookForTest(fn func()) {
	if fn == nil {
		beforeSnapshotCallForTest.Store((func())(nil))
		return
	}
	beforeSnapshotCallForTest.Store(fn)
}

// RunContainedFinalizerForTest invokes the finalizer directly in tests.
func RunContainedFinalizerForTest(handle *ContainedProcess) {
	containedFinalizer(handle)
}

// ObserveFinalizerForTest chains fn after the finalizer on handle in tests.
func ObserveFinalizerForTest(handle *ContainedProcess, fn func()) {
	runtime.SetFinalizer(handle, nil)
	runtime.SetFinalizer(handle, func(target *ContainedProcess) {
		containedFinalizer(target)
		if fn != nil {
			fn()
		}
	})
}

// MergeEnvWithCaseForTest exposes mergeEnvWithCase for cross-platform unit testing.
func MergeEnvWithCaseForTest(base []string, overrides map[string]string, caseInsensitive bool) []string {
	return mergeEnvWithCase(base, overrides, caseInsensitive)
}

// BuildCmdEnvForTest exposes buildCmdEnv for unit testing.
func BuildCmdEnvForTest(envClear bool, overrides map[string]string) []string {
	return buildCmdEnv(envClear, overrides)
}

// WinWaitOutcomeForTest mirrors winWaitOutcome for cross-platform loop tests.
type WinWaitOutcomeForTest = winWaitOutcome

const (
	WinWaitSignaledForTest = winWaitSignaled
	WinWaitTimeoutForTest  = winWaitTimeout
	WinWaitErrorForTest    = winWaitError
)

// WindowsContainedLoopOpsForTest mirrors windowsContainedLoopOps for cross-platform tests.
type WindowsContainedLoopOpsForTest struct {
	WaitProcess      func(timeoutMS uint32) (WinWaitOutcomeForTest, error)
	GetExitCode      func() (uint32, error)
	TerminateJob     func() error
	ObserveJob       func() ContainmentCompletion
	CloseJob         func() error
	TerminateProcess func() error
	CloseProcess     func() error
}

// RunWindowsContainedLoopForTest exposes runWindowsContainedLoop for unit testing.
func RunWindowsContainedLoopForTest(
	ctx context.Context,
	execTimeout time.Duration,
	killTimeout time.Duration,
	config TimeoutConfig,
	id ContainmentIdentity,
	ops WindowsContainedLoopOpsForTest,
) (*TimeoutResult, error) {
	return runWindowsContainedLoop(ctx, execTimeout, killTimeout, config, id, nil, windowsContainedLoopOps{
		waitProcess:      ops.WaitProcess,
		getExitCode:      ops.GetExitCode,
		terminateJob:     ops.TerminateJob,
		observeJob:       ops.ObserveJob,
		closeJob:         ops.CloseJob,
		terminateProcess: ops.TerminateProcess,
		closeProcess:     ops.CloseProcess,
	})
}
