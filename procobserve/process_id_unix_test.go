// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux || darwin

package procobserve_test

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/3leaps/sysprims/procobserve"
)

func TestCollectProcessIdentifierLiveSelfAndUnsafePIDs(t *testing.T) {
	opts := procobserve.DefaultProcessCollectionOptions()
	opts.Namespace = "example.test/processes"
	opts.HostNamespace = "example.test/hosts"
	opts.ObservedAt = "2026-12-01T12:00:00Z"

	if _, err := procobserve.CollectProcessIdentifier(0, opts); err == nil {
		t.Fatal("expected error for PID 0")
	}
	if _, err := procobserve.CollectProcessIdentifier(^uint32(0), opts); err == nil {
		t.Fatal("expected error for u32::MAX PID")
	}

	hostOpts := procobserve.DefaultHostCollectionOptions()
	hostOpts.Namespace = opts.HostNamespace
	hostOpts.ObservedAt = opts.ObservedAt
	host, err := procobserve.CollectHostIdentifier(hostOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier failed: %v", err)
	}

	selfPID := uint32(os.Getpid())
	if host.Composite == nil {
		if runtime.GOOS != "linux" {
			t.Fatalf("expected established host composite on %s", runtime.GOOS)
		}
		if _, err := procobserve.CollectProcessIdentifier(selfPID, opts); err == nil || !strings.Contains(err.Error(), "host-scope-unavailable") {
			t.Fatalf("expected fail-closed host-scope-unavailable in container without machine-id, got %v", err)
		}
		return
	}

	a1, err := procobserve.CollectProcessIdentifier(selfPID, opts)
	if err != nil {
		t.Fatalf("CollectProcessIdentifier(self) pass 1 failed: %v", err)
	}
	a2, err := procobserve.CollectProcessIdentifier(selfPID, opts)
	if err != nil {
		t.Fatalf("CollectProcessIdentifier(self) pass 2 failed: %v", err)
	}
	if a1.Identifier.Value != a2.Identifier.Value {
		t.Fatalf("self process identifier drifted: %q vs %q", a1.Identifier.Value, a2.Identifier.Value)
	}
	u1, err := a1.UUIDv8()
	if err != nil {
		t.Fatalf("UUIDv8 failed: %v", err)
	}
	u2, err := a2.UUIDv8()
	if err != nil || u1 != u2 {
		t.Fatalf("UUIDv8 drifted: (%q, %v) vs %q", u2, err, u1)
	}
	r1, err := a1.CanonicalReportBytes()
	if err != nil {
		t.Fatalf("CanonicalReportBytes pass 1 failed: %v", err)
	}
	r2, err := a2.CanonicalReportBytes()
	if err != nil {
		t.Fatalf("CanonicalReportBytes pass 2 failed: %v", err)
	}
	if string(r1) != string(r2) {
		t.Fatalf("canonical report bytes differed across identical runs")
	}
}
