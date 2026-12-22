// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package timeout

import "golang.org/x/sys/windows"

// SetWindowsTerminateJobForTest overrides TerminateJobObject in Windows tests.
func SetWindowsTerminateJobForTest(fn func(windows.Handle, uint32) error) {
	if fn == nil {
		windowsTerminateJobFnForTest.Store((func(windows.Handle, uint32) error)(nil))
		return
	}
	windowsTerminateJobFnForTest.Store(fn)
}
