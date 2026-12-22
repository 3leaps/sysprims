// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package timeout

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/3leaps/sysprims/session"
	"github.com/3leaps/sysprims/syserror"
)

func waitForUnreapedZombie(t *testing.T, pid uint32) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		exited, err := verifyOwnedChildSlot(pid)
		if err != nil {
			t.Fatalf("verifyOwnedChildSlot(%d) failed: %v", pid, err)
		}
		if exited {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("child %d did not transition to unreaped zombie before deadline", pid)
}

func TestObserveOwnedZombieStartTimeMS(t *testing.T) {
	if got := observeOwnedZombieStartTimeMS(uint32(os.Getpid())); got != 0 { // #nosec G115 -- current PID is positive
		t.Fatalf("expected 0 for live non-zombie process, got %d", got)
	}

	beforeMS := uint64(time.Now().Add(-5 * time.Second).UnixMilli()) // #nosec G115 -- wall clock after Unix epoch
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	defer func() {
		_ = cmd.Wait()
	}()

	pid := uint32(cmd.Process.Pid) // #nosec G115 -- started child PID is positive
	waitForUnreapedZombie(t, pid)
	afterMS := uint64(time.Now().Add(5 * time.Second).UnixMilli()) // #nosec G115 -- wall clock after Unix epoch

	startMS := observeOwnedZombieStartTimeMS(pid)
	if startMS < beforeMS || startMS > afterMS {
		t.Fatalf("expected zombie StartTimeUnixMS in [%d, %d], got %d", beforeMS, afterMS, startMS)
	}

	// Regular live-process observation and liveness checks must continue to treat
	// zombies as absent/dead.
	_, _, present, err := observeProcessIdentity(pid)
	if present || !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("expected observeProcessIdentity(zombie) to return NotFound, got present=%v err=%v", present, err)
	}
	live, err := isProcessLive(pid)
	if err != nil || live {
		t.Fatalf("expected isProcessLive(zombie) to return (false, nil), got (%v, %v)", live, err)
	}
}

func TestNewUnixContainmentGuardOwnedZombiePreservesStartTime(t *testing.T) {
	beforeMS := uint64(time.Now().Add(-5 * time.Second).UnixMilli()) // #nosec G115 -- wall clock after Unix epoch
	cmd := exec.Command("/bin/sh", "-c", "exit 3")
	receipt, err := session.SpawnWithSessionReceipt(cmd)
	if err != nil {
		t.Fatalf("SpawnWithSessionReceipt: %v", err)
	}
	pid := receipt.ChildPID()
	waitForUnreapedZombie(t, pid)
	afterMS := uint64(time.Now().Add(5 * time.Second).UnixMilli()) // #nosec G115 -- wall clock after Unix epoch

	guard, err := newUnixContainmentGuard(cmd, receipt)
	if err != nil {
		cleanupFailedSpawnChild(cmd)
		t.Fatalf("newUnixContainmentGuard on unreaped zombie failed: %v", err)
	}
	defer guard.dropGuard()

	id := guard.identity()
	if id.PID != pid {
		t.Fatalf("expected PID %d, got %+v", pid, id)
	}
	if id.ExePath != "" {
		t.Fatalf("expected empty ExePath on unreaped-zombie fallback, got %+v", id)
	}
	if id.StartTimeUnixMS < beforeMS || id.StartTimeUnixMS > afterMS {
		t.Fatalf("expected zombie StartTimeUnixMS in [%d, %d], got %+v", beforeMS, afterMS, id)
	}

	// validateBeforeSignal must still accept the unreaped zombie via waitid
	// ownership even with StartTimeUnixMS populated.
	verified, err := guard.validateBeforeSignal()
	if err != nil {
		t.Fatalf("validateBeforeSignal on unreaped zombie failed: %v", err)
	}
	if verified {
		t.Fatalf("expected identityMetadataVerified=false for zombie, got true")
	}
}
