// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package timeout

// SetUnixVerifyOwnedChildSlotForTest overrides verifyOwnedChildSlot in Unix tests.
func SetUnixVerifyOwnedChildSlotForTest(fn func(uint32) (bool, error)) {
	if fn == nil {
		verifyOwnedChildSlotFnForTest.Store((func(uint32) (bool, error))(nil))
		return
	}
	verifyOwnedChildSlotFnForTest.Store(fn)
}

// SetUnixReapContainedChildForTest injects a reap error after completion observation in Unix tests.
func SetUnixReapContainedChildForTest(fn func() error) {
	if fn == nil {
		reapContainedChildFnForTest.Store((func() error)(nil))
		return
	}
	reapContainedChildFnForTest.Store(fn)
}

// SetUnixObserveCompletionForTest overrides completion observation in Unix tests.
func SetUnixObserveCompletionForTest(fn func(uint32, uint32) ContainmentCompletion) {
	if fn == nil {
		observeCompletionFnForTest.Store((func(uint32, uint32) ContainmentCompletion)(nil))
		return
	}
	observeCompletionFnForTest.Store(fn)
}
