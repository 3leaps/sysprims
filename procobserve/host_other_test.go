// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin

package procobserve_test

import (
	"testing"

	"github.com/3leaps/sysprims/procobserve"
)

func TestCollectHostIdentifierUnsupported(t *testing.T) {
	opts := procobserve.DefaultHostCollectionOptions()
	opts.Namespace = "example.test/unsupported"
	opts.ObservedAt = "2026-11-30T12:00:00Z"

	collected, err := procobserve.CollectHostIdentifier(opts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier failed: %v", err)
	}
	if collected.Composite != nil {
		t.Fatalf("expected nil composite on unsupported OS, got %+v", collected.Composite)
	}
	if _, ok, err := collected.CompositeUUIDv8(); err != nil || ok {
		t.Fatalf("expected CompositeUUIDv8 unavailable, got (%v, %v)", ok, err)
	}
}
