// SPDX-License-Identifier: MIT OR Apache-2.0

package procobserve_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/3leaps/sysprims/evidence"
	"github.com/3leaps/sysprims/procobserve"
)

func TestDefaultHostProducerRevisionNonZero(t *testing.T) {
	rev := procobserve.DefaultHostProducerRevision()
	if !strings.HasPrefix(rev, "sha256:") || len(rev) != 7+64 {
		t.Fatalf("unexpected producer revision format: %q", rev)
	}
	if rev == "sha256:"+strings.Repeat("0", 64) {
		t.Fatal("producer revision must not be all-zeros")
	}
}

func TestParseIORegIOPlatformUUID(t *testing.T) {
	sample := `
+-o Root  <class IORegistryEntry, id 0x100000100, retain 25>
  +-o Mac16,1  <class IOPlatformExpertDevice, id 0x100000110>
    {
      "IOPlatformUUID" = "550E8400-E29B-41D4-A716-446655440000"
    }
`
	got, err := procobserve.ParseIORegIOPlatformUUID(sample)
	if err != nil || got != "550E8400-E29B-41D4-A716-446655440000" {
		t.Fatalf("valid ioreg: got (%q, %v)", got, err)
	}
	if _, err := procobserve.ParseIORegIOPlatformUUID("no uuid"); err == nil {
		t.Fatal("expected error for missing IOPlatformUUID")
	}
	dup := "\"IOPlatformUUID\" = \"550E8400-E29B-41D4-A716-446655440000\"\n\"IOPlatformUUID\" = \"660E8400-E29B-41D4-A716-446655440000\"\n"
	if _, err := procobserve.ParseIORegIOPlatformUUID(dup); err == nil {
		t.Fatal("expected error for duplicate IOPlatformUUID")
	}
}

func TestLinuxFakeRootHostCollectionAndNegativeControls(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("unix fake-root tests require linux or darwin")
	}
	sentinel := "0123456789abcdef0123456789abcdef"

	// Valid Linux fake root
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "proc/sys/kernel/random"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/machine-id"), []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/sys/kernel/random/boot_id"), []byte("550e8400-e29b-41d4-a716-446655440000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	opts := procobserve.DefaultHostCollectionOptions()
	opts.Namespace = "example.test/hosts"
	opts.ObservedAt = "2026-11-30T12:00:00Z"
	opts.RootDir = root

	collected, err := procobserve.CollectHostIdentifier(opts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(ok): %v", err)
	}
	if collected.Composite == nil {
		t.Fatal("expected composite identifier")
	}
	reportBytes, err := collected.CanonicalReportBytes()
	if err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := collected.CanonicalPayloadBytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(reportBytes), sentinel) || strings.Contains(string(payloadBytes), sentinel) {
		t.Fatal("raw machine-id sentinel leaked into canonical JSON")
	}

	// Symlink machine-id -> error (symlink-or-non-regular), zero identifiers emitted
	symRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	realPath := filepath.Join(symRoot, "etc/real-id")
	if err := os.WriteFile(realPath, []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, filepath.Join(symRoot, "etc/machine-id")); err != nil {
		t.Fatal(err)
	}
	symOpts := opts
	symOpts.RootDir = symRoot
	symCollected, err := procobserve.CollectHostIdentifier(symOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(symlink): %v", err)
	}
	if symCollected.Composite != nil {
		t.Fatal("symlink machine-id must not produce composite")
	}
	if idents, _ := symCollected.Report["identifiers"].([]any); len(idents) != 0 {
		t.Fatalf("expected 0 identifiers for symlink machine-id, got %d", len(idents))
	}

	// All-zero machine-id -> error (all-zero), zero identifiers emitted
	zeroRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(zeroRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zeroRoot, "etc/machine-id"), []byte(strings.Repeat("0", 32)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	zeroOpts := opts
	zeroOpts.RootDir = zeroRoot
	zeroCollected, err := procobserve.CollectHostIdentifier(zeroOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(all-zero): %v", err)
	}
	if zeroCollected.Composite != nil {
		t.Fatal("all-zero machine-id must not produce composite")
	}

	// Fallback to /var/lib/dbus/machine-id when /etc/machine-id is missing + default DMI not-probed
	fbRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fbRoot, "var/lib/dbus"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fbRoot, "var/lib/dbus/machine-id"), []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fbOpts := opts
	fbOpts.RootDir = fbRoot
	fbCollected, err := procobserve.CollectHostIdentifier(fbOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(dbus fallback): %v", err)
	}
	if fbCollected.Composite == nil || fbCollected.Composite.Value != collected.Composite.Value {
		t.Fatalf("dbus fallback composite mismatch: got %+v, want %+v", fbCollected.Composite, collected.Composite)
	}
	sources, _ := fbCollected.Payload["sources"].([]any)
	if len(sources) != 2 {
		t.Fatalf("expected 2 Linux sources, got %d", len(sources))
	}
	dmiSrc, _ := sources[1].(map[string]any)
	if dmiSrc["status"] != "not-probed" {
		t.Fatalf("default DMI status: got %v, want not-probed", dmiSrc["status"])
	}

	// Opt-in DMI observed and inaccessible
	dmiRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dmiRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dmiRoot, "sys/class/dmi/id"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dmiRoot, "etc/machine-id"), []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dmiPath := filepath.Join(dmiRoot, "sys/class/dmi/id/product_uuid")
	if err := os.WriteFile(dmiPath, []byte("550e8400-e29b-41d4-a716-446655440000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dmiOpts := opts
	dmiOpts.RootDir = dmiRoot
	dmiOpts.ProbeDMIProductUUID = true
	dmiObs, err := procobserve.CollectHostIdentifier(dmiOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(dmi observed): %v", err)
	}
	dmiSources, _ := dmiObs.Payload["sources"].([]any)
	if dmiSources[1].(map[string]any)["status"] != "observed" {
		t.Fatalf("expected observed DMI, got %v", dmiSources[1])
	}
	expectedDMI, err := evidence.DeriveObservedHostSource(opts.Namespace, evidence.HostSourceDMIProductUUID, "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	gotDMI, ok := dmiObs.Sources[evidence.HostSourceDMIProductUUID]
	if !ok || gotDMI.Value != expectedDMI.Value {
		t.Fatalf("DMI derived identifier mismatch: got (%+v, %v), want %+v", gotDMI, ok, expectedDMI)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(dmiPath, 0o000); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(dmiPath, 0o600) }()
		dmiInacc, err := procobserve.CollectHostIdentifier(dmiOpts)
		if err != nil {
			t.Fatalf("CollectHostIdentifier(dmi inaccessible): %v", err)
		}
		inaccSources, _ := dmiInacc.Payload["sources"].([]any)
		if inaccSources[1].(map[string]any)["status"] != "inaccessible" {
			t.Fatalf("expected inaccessible DMI, got %v", inaccSources[1])
		}
	}

	// Symlinked ancestor (etc -> outside dir) refused (GR-02)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "machine-id"), []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	escRoot := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(escRoot, "etc")); err != nil {
		t.Fatal(err)
	}
	escOpts := opts
	escOpts.RootDir = escRoot
	escCollected, err := procobserve.CollectHostIdentifier(escOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(symlink ancestor): %v", err)
	}
	if escCollected.Composite != nil {
		t.Fatal("symlinked etc ancestor must not produce composite")
	}

	// Double trailing LF in boot_id rejected as invalid-boot-id (GR-04)
	dblRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dblRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dblRoot, "proc/sys/kernel/random"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dblRoot, "etc/machine-id"), []byte(sentinel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dblRoot, "proc/sys/kernel/random/boot_id"), []byte("550e8400-e29b-41d4-a716-446655440000\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dblOpts := opts
	dblOpts.RootDir = dblRoot
	dblCollected, err := procobserve.CollectHostIdentifier(dblOpts)
	if err != nil {
		t.Fatalf("CollectHostIdentifier(double LF boot_id): %v", err)
	}
	cont := dblCollected.Payload["continuity"].(map[string]any)["boot_id"].(map[string]any)
	if cont["status"] != "error" || cont["reason"] != "invalid-boot-id" {
		t.Fatalf("double LF boot_id: got %v, want error/invalid-boot-id", cont)
	}
}

func TestLiveHostIdentifierCollection(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("live host qualification test runs on darwin/linux")
	}
	opts := procobserve.DefaultHostCollectionOptions()
	opts.Namespace = "example.test/live-qualification"
	opts.ObservedAt = "2026-11-30T12:00:00Z"

	collected, err := procobserve.CollectHostIdentifier(opts)
	if err != nil {
		t.Fatalf("live CollectHostIdentifier failed: %v", err)
	}
	if runtime.GOOS == "darwin" {
		if collected.Composite == nil {
			t.Fatal("expected composite on darwin")
		}
		if collected.Composite.Stability != "device" || collected.Composite.CloneBehavior != "unknown" {
			t.Fatalf("unexpected darwin composite metadata: %+v", collected.Composite)
		}
		if _, ok, err := collected.CompositeUUIDv8(); err != nil || !ok {
			t.Fatalf("CompositeUUIDv8 failed: (%v, %v)", ok, err)
		}
	}
}
