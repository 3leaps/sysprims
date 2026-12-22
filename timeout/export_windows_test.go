// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package timeout

import "golang.org/x/sys/windows"

// SetWindowsCreateJobForTest overrides CreateJobObject in Windows tests.
func SetWindowsCreateJobForTest(fn func() (windows.Handle, error)) {
	if fn == nil {
		windowsCreateJobFnForTest.Store((func() (windows.Handle, error))(nil))
		return
	}
	windowsCreateJobFnForTest.Store(fn)
}

// SetWindowsAssignJobForTest overrides AssignProcessToJobObject in Windows tests.
func SetWindowsAssignJobForTest(fn func(windows.Handle, windows.Handle) error) {
	if fn == nil {
		windowsAssignJobFnForTest.Store((func(windows.Handle, windows.Handle) error)(nil))
		return
	}
	windowsAssignJobFnForTest.Store(fn)
}

// SetWindowsIsProcessInJobForTest overrides IsProcessInJob in Windows tests.
func SetWindowsIsProcessInJobForTest(fn func(windows.Handle, windows.Handle) (bool, error)) {
	if fn == nil {
		windowsIsProcessInJobFnForTest.Store((func(windows.Handle, windows.Handle) (bool, error))(nil))
		return
	}
	windowsIsProcessInJobFnForTest.Store(fn)
}

// SetWindowsResumeThreadForTest overrides ResumeThread in Windows tests.
func SetWindowsResumeThreadForTest(fn func(windows.Handle) (uint32, error)) {
	if fn == nil {
		windowsResumeThreadFnForTest.Store((func(windows.Handle) (uint32, error))(nil))
		return
	}
	windowsResumeThreadFnForTest.Store(fn)
}

// SetWindowsTerminateJobForTest overrides TerminateJobObject in Windows tests.
func SetWindowsTerminateJobForTest(fn func(windows.Handle, uint32) error) {
	if fn == nil {
		windowsTerminateJobFnForTest.Store((func(windows.Handle, uint32) error)(nil))
		return
	}
	windowsTerminateJobFnForTest.Store(fn)
}

// SetWindowsTerminateSuspendedForTest overrides suspended child termination/reap in Windows tests.
func SetWindowsTerminateSuspendedForTest(fn func(windows.Handle) error) {
	if fn == nil {
		windowsTerminateSuspendedFnForTest.Store((func(windows.Handle) error)(nil))
		return
	}
	windowsTerminateSuspendedFnForTest.Store(fn)
}
