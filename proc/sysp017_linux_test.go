//go:build linux

package proc

import (
	"testing"

	"github.com/3leaps/sysprims/syserror"
)

func TestResolvePinnedCwdLinuxObserverUnresolvableMount(t *testing.T) {
	// Simulate a live linked directory (nlink=2) on a target-only mount whose
	// display path does not exist in the observer's filesystem view.
	const foreignPath = "/nonexistent-target-mount-ns/app/work"
	got, err := resolvePinnedCwdLinux(
		1234,
		func() (uint64, error) { return 2, nil },
		func() (string, error) { return foreignPath, nil },
		func(e error) error { return e },
	)
	if err != nil {
		t.Fatalf("expected nil error for live linked cross-mount CWD, got %v", err)
	}
	if got != foreignPath {
		t.Fatalf("got %q, want %q", got, foreignPath)
	}
}

func TestResolvePinnedCwdLinuxUnlinkedBeforeOrAfterReadlink(t *testing.T) {
	// Unlinked before readlink (nlink=0).
	if _, err := resolvePinnedCwdLinux(
		1234,
		func() (uint64, error) { return 0, nil },
		func() (string, error) { return "/tmp/gone (deleted)", nil },
		func(e error) error { return e },
	); !syserror.IsCode(err, syserror.ErrResourceUnavailable) {
		t.Fatalf("unlinked before readlink: expected ErrResourceUnavailable, got %v", err)
	}

	// Unlinked between first fstat and second fstat.
	calls := 0
	if _, err := resolvePinnedCwdLinux(
		1234,
		func() (uint64, error) {
			calls++
			if calls == 1 {
				return 2, nil
			}
			return 0, nil
		},
		func() (string, error) { return "/tmp/raced (deleted)", nil },
		func(e error) error { return e },
	); !syserror.IsCode(err, syserror.ErrResourceUnavailable) {
		t.Fatalf("unlinked during readlink: expected ErrResourceUnavailable, got %v", err)
	}
}
