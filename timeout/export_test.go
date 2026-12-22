// SPDX-License-Identifier: MIT OR Apache-2.0

package timeout

import (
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

// CleanupWindowsJobOnCompleteForTest exposes cleanupWindowsJobOnComplete for unit testing.
func CleanupWindowsJobOnCompleteForTest(
	terminateJob func() error,
	observeJob func() ContainmentCompletion,
	closeJob func() error,
) ContainmentCompletion {
	return cleanupWindowsJobOnComplete(windowsJobCleanupOps{
		terminateJob: terminateJob,
		observeJob:   observeJob,
		closeJob:     closeJob,
	})
}

// CleanupWindowsJobOnTimeoutForTest exposes cleanupWindowsJobOnTimeout for unit testing.
func CleanupWindowsJobOnTimeoutForTest(
	waitDone <-chan struct{},
	killTimeout time.Duration,
	terminateJob func() error,
	observeJob func() ContainmentCompletion,
	closeJob func() error,
	fallbackKill func() error,
) ContainmentCompletion {
	return cleanupWindowsJobOnTimeout(waitDone, killTimeout, windowsJobCleanupOps{
		terminateJob: terminateJob,
		observeJob:   observeJob,
		closeJob:     closeJob,
		fallbackKill: fallbackKill,
	})
}
