// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build unix

package timeout_test

import (
	"testing"
	"time"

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
