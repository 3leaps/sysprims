// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package timeout_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/3leaps/sysprims/syserror"
	"github.com/3leaps/sysprims/timeout"
)

func TestWindowsSpawnContainedEmptyPathFailsClosed(t *testing.T) {
	_, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{"cmd.exe", "/C", "exit", "0"},
		Env:  map[string]string{"PATH": ""},
	})
	if !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("expected ErrNotFound with empty PATH, got %v", err)
	}
}

func TestWindowsSpawnContainedBatchNeutralizesMetacharacters(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "safe.bat")
	sentinel := filepath.Join(dir, "injected.txt")
	if err := os.WriteFile(script, []byte("@echo off\r\nexit /b 0\r\n"), 0o600); err != nil {
		t.Fatalf("write batch script: %v", err)
	}

	h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{
			script,
			`"`,
			`& echo pwned > "` + sentinel + `" & rem `,
			`%COMSPEC%`,
		},
	})
	if err != nil {
		t.Fatalf("SpawnContained(.bat) failed: %v", err)
	}
	defer func() { _ = h.Close() }()

	snap, err := h.Wait(5 * time.Second)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if snap.LeaderStatus != "completed" {
		t.Fatalf("leader_status = %q, want completed", snap.LeaderStatus)
	}
	if snap.TreeKillReliability != timeout.ReliabilityGuaranteed {
		t.Fatalf("reliability = %q, want guaranteed", snap.TreeKillReliability)
	}
	if snap.BoundaryStrength != timeout.BoundaryKernelEnforcedJob {
		t.Fatalf("boundary = %q, want kernel_enforced_job", snap.BoundaryStrength)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("sentinel file %s must not be created (CVE-2024-24576 regression)", sentinel)
	}
}

func TestWindowsSpawnContainedRelativeCwdAndScript(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	script := filepath.Join(sub, "run.cmd")
	marker := filepath.Join(sub, "ran.txt")
	if err := os.WriteFile(script, []byte("@echo off\r\necho ok > ran.txt\r\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	cwd := sub
	h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{`.\run.cmd`},
		Cwd:  &cwd,
	})
	if err != nil {
		t.Fatalf("SpawnContained(relative script + cwd) failed: %v", err)
	}
	defer func() { _ = h.Close() }()

	snap, err := h.Wait(5 * time.Second)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if snap.LeaderStatus != "completed" {
		t.Fatalf("leader_status = %q, want completed", snap.LeaderStatus)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("expected marker %s to exist: %v", marker, statErr)
	}
}

func TestWindowsSpawnContainedRapidFastExitLoop(t *testing.T) {
	for i := 0; i < 20; i++ {
		h := spawnTrue(t)
		snap, err := h.Wait(5 * time.Second)
		if err != nil {
			_ = h.Close()
			t.Fatalf("iter %d wait: %v", i, err)
		}
		if snap.LeaderStatus != "completed" {
			_ = h.Close()
			t.Fatalf("iter %d leader_status=%q", i, snap.LeaderStatus)
		}
		if err := h.Close(); err != nil {
			t.Fatalf("iter %d close: %v", i, err)
		}
	}
}
