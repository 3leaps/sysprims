// SPDX-License-Identifier: MIT OR Apache-2.0

package proc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/3leaps/sysprims/syserror"
)

type hostLoadFixtureSource struct {
	Status     string  `json:"status"`
	Text       *string `json:"text"`
	RawHex     *string `json:"raw_hex"`
	I32        *int32  `json:"i32"`
	U32        *uint32 `json:"u32"`
	U64        *string `json:"u64"`
	MemoryLoad *uint32 `json:"memory_load"`
	TotalPhys  *string `json:"total_phys"`
	AvailPhys  *string `json:"avail_phys"`
}

func fixtureErr(status string) *rawHostSourceError {
	switch status {
	case "permission_denied":
		return &rawHostSourceError{kind: rawErrPermissionDenied, errno: 13}
	case "not_found":
		return &rawHostSourceError{kind: rawErrNotFound, errno: 2}
	case "unsupported":
		return &rawHostSourceError{kind: rawErrUnsupported, errno: 95}
	default:
		return &rawHostSourceError{kind: rawErrOther, errno: 5}
	}
}

func fxText(s *hostLoadFixtureSource) rawTextResult {
	if s == nil {
		return rawTextResult{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
	}
	if s.Status != "ok" {
		return rawTextResult{err: fixtureErr(s.Status)}
	}
	if s.Text == nil {
		return rawTextResult{}
	}
	return rawTextResult{text: *s.Text}
}

func fxI32(s *hostLoadFixtureSource) rawI32Result {
	if s == nil {
		return rawI32Result{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
	}
	if s.Status != "ok" {
		return rawI32Result{err: fixtureErr(s.Status)}
	}
	return rawI32Result{val: *s.I32}
}

func fxU32(s *hostLoadFixtureSource) rawU32Result {
	if s == nil {
		return rawU32Result{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
	}
	if s.Status != "ok" {
		return rawU32Result{err: fixtureErr(s.Status)}
	}
	return rawU32Result{val: *s.U32}
}

func fxU64(t *testing.T, s *hostLoadFixtureSource) rawU64Result {
	t.Helper()
	if s == nil {
		return rawU64Result{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
	}
	if s.Status != "ok" {
		return rawU64Result{err: fixtureErr(s.Status)}
	}
	v, r := parseCanonicalU64Decimal(*s.U64)
	if r != "" {
		t.Fatalf("invalid fixture u64 %q", *s.U64)
	}
	return rawU64Result{val: v}
}

func fxBytes(t *testing.T, s *hostLoadFixtureSource) rawBytesResult {
	t.Helper()
	if s == nil {
		return rawBytesResult{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
	}
	if s.Status != "ok" {
		return rawBytesResult{err: fixtureErr(s.Status)}
	}
	var raw []byte
	if s.RawHex != nil && *s.RawHex != "" {
		var err error
		raw, err = hex.DecodeString(*s.RawHex)
		if err != nil {
			t.Fatalf("decode raw_hex: %v", err)
		}
	}
	return rawBytesResult{data: raw}
}

func hostLoadVectorsPath() string {
	if envPath := os.Getenv("HOST_LOAD_CONFORMANCE_VECTORS"); envPath != "" {
		return envPath
	}
	if procVec := os.Getenv("PROC_CONFORMANCE_VECTORS"); procVec != "" {
		return filepath.Join(filepath.Dir(procVec), "host-load-v1.json")
	}
	return filepath.Join("..", "testdata", "conformance", "proc", "host-load-v1.json")
}

func TestHostLoadConformanceVectors(t *testing.T) {
	path := hostLoadVectorsPath()
	raw, err := os.ReadFile(path) // #nosec G304 G703 -- test harness reads conformance vector file path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var doc struct {
		SchemaID         string `json:"schema_id"`
		CollectorVectors []struct {
			ID        string `json:"id"`
			Platform  string `json:"platform"`
			Timestamp string `json:"timestamp"`
			Inputs    struct {
				CPUOnline            *hostLoadFixtureSource           `json:"cpu_online"`
				LoadAvg              *hostLoadFixtureSource           `json:"loadavg"`
				Meminfo              *hostLoadFixtureSource           `json:"meminfo"`
				PSICPU               *hostLoadFixtureSource           `json:"psi_cpu"`
				PSIMemory            *hostLoadFixtureSource           `json:"psi_memory"`
				PSIIO                *hostLoadFixtureSource           `json:"psi_io"`
				SelfCgroupBefore     *hostLoadFixtureSource           `json:"self_cgroup_before"`
				SelfCgroupAfter      *hostLoadFixtureSource           `json:"self_cgroup_after"`
				Mountinfo            *hostLoadFixtureSource           `json:"mountinfo"`
				CgroupFiles          map[string]hostLoadFixtureSource `json:"cgroup_files"`
				HWLogicalCPU         *hostLoadFixtureSource           `json:"hw_logicalcpu"`
				VMLoadAvg            *hostLoadFixtureSource           `json:"vm_loadavg"`
				HWMemsize            *hostLoadFixtureSource           `json:"hw_memsize"`
				VMPressureLevel      *hostLoadFixtureSource           `json:"vm_pressure_level"`
				ActiveProcessorCount *hostLoadFixtureSource           `json:"active_processor_count"`
				MemoryStatus         *hostLoadFixtureSource           `json:"memory_status"`
			} `json:"inputs"`
			ExpectedSnapshot      json.RawMessage `json:"expected_snapshot"`
			ExpectedErrorCategory string          `json:"expected_error_category"`
		} `json:"collector_vectors"`
		WireRejectionVectors []struct {
			ID      string          `json:"id"`
			Payload json.RawMessage `json:"payload"`
		} `json:"wire_rejection_vectors"`
		RawWireRejectionVectors []struct {
			ID      string `json:"id"`
			RawJSON string `json:"raw_json"`
		} `json:"raw_wire_rejection_vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	if doc.SchemaID != HostLoadSnapshotSchemaID {
		t.Fatalf("schema_id = %q, want %q", doc.SchemaID, HostLoadSnapshotSchemaID)
	}

	for _, v := range doc.CollectorVectors {
		t.Run(v.ID, func(t *testing.T) {
			var snap *HostLoadSnapshot
			var callErr error
			switch v.Platform {
			case "linux":
				snap, callErr = assembleLinuxHostLoad(
					v.Timestamp,
					fxText(v.Inputs.CPUOnline),
					fxText(v.Inputs.LoadAvg),
					fxText(v.Inputs.Meminfo),
					fxText(v.Inputs.PSICPU),
					fxText(v.Inputs.PSIMemory),
					fxText(v.Inputs.PSIIO),
					fxText(v.Inputs.SelfCgroupBefore),
					fxText(v.Inputs.Mountinfo),
					func(p string) rawTextResult {
						entry, ok := v.Inputs.CgroupFiles[p]
						if !ok {
							return fxText(nil)
						}
						return fxText(&entry)
					},
					func() rawTextResult { return fxText(v.Inputs.SelfCgroupAfter) },
				)
			case "macos":
				snap, callErr = assembleMacOSHostLoad(
					v.Timestamp,
					fxI32(v.Inputs.HWLogicalCPU),
					fxBytes(t, v.Inputs.VMLoadAvg),
					fxU64(t, v.Inputs.HWMemsize),
					fxI32(v.Inputs.VMPressureLevel),
				)
			case "windows":
				var ms rawWinMemResult
				if v.Inputs.MemoryStatus == nil {
					ms = rawWinMemResult{err: &rawHostSourceError{kind: rawErrNotFound, errno: 2}}
				} else if v.Inputs.MemoryStatus.Status != "ok" {
					ms = rawWinMemResult{err: fixtureErr(v.Inputs.MemoryStatus.Status)}
				} else {
					tot, _ := parseCanonicalU64Decimal(*v.Inputs.MemoryStatus.TotalPhys)
					avail, _ := parseCanonicalU64Decimal(*v.Inputs.MemoryStatus.AvailPhys)
					ms = rawWinMemResult{
						val: rawWindowsMemoryStatus{
							memoryLoad: *v.Inputs.MemoryStatus.MemoryLoad,
							totalPhys:  tot,
							availPhys:  avail,
						},
					}
				}
				snap, callErr = assembleWindowsHostLoad(
					v.Timestamp,
					fxU32(v.Inputs.ActiveProcessorCount),
					ms,
				)
			default:
				t.Fatalf("unexpected fixture platform %q", v.Platform)
			}

			if len(v.ExpectedSnapshot) > 0 && string(v.ExpectedSnapshot) != "null" {
				if callErr != nil {
					t.Fatalf("unexpected error: %v", callErr)
				}
				if err := snap.Validate(); err != nil {
					t.Fatalf("Validate() failed: %v", err)
				}
				gotBytes, err := json.Marshal(snap)
				if err != nil {
					t.Fatalf("Marshal: %v", err)
				}
				var gotAny, wantAny any
				if err := json.Unmarshal(gotBytes, &gotAny); err != nil {
					t.Fatalf("unmarshal got: %v", err)
				}
				if err := json.Unmarshal(v.ExpectedSnapshot, &wantAny); err != nil {
					t.Fatalf("unmarshal want: %v", err)
				}
				if !reflect.DeepEqual(gotAny, wantAny) {
					t.Fatalf("wire mismatch:\ngot:  %s\nwant: %s", string(gotBytes), string(v.ExpectedSnapshot))
				}

				roundTripped, err := ParseHostLoadSnapshotJSON(gotBytes)
				if err != nil {
					t.Fatalf("ParseHostLoadSnapshotJSON round-trip failed: %v", err)
				}
				if !reflect.DeepEqual(roundTripped, snap) {
					t.Fatalf("round-trip struct mismatch:\ngot:  %+v\nwant: %+v", roundTripped, snap)
				}
			} else {
				if callErr == nil {
					t.Fatalf("expected error category %q, got snapshot %+v", v.ExpectedErrorCategory, snap)
				}
				code, ok := syserror.CodeOf(callErr)
				if !ok || code.Category() != v.ExpectedErrorCategory {
					t.Fatalf("got (%v, %v), want category %q", code, callErr, v.ExpectedErrorCategory)
				}
			}
		})
	}

	for _, rv := range doc.WireRejectionVectors {
		t.Run(rv.ID, func(t *testing.T) {
			got, err := ParseHostLoadSnapshotJSON(rv.Payload)
			if err == nil || !syserror.IsCode(err, syserror.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument, got (%+v, %v)", got, err)
			}
		})
	}

	for _, rrv := range doc.RawWireRejectionVectors {
		t.Run(rrv.ID, func(t *testing.T) {
			got, err := ParseHostLoadSnapshotJSON([]byte(rrv.RawJSON))
			if err == nil || !syserror.IsCode(err, syserror.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument, got (%+v, %v)", got, err)
			}
		})
	}
}

func TestLiveHostLoadSmoke(t *testing.T) {
	snap, err := HostLoad()
	if err != nil {
		t.Fatalf("HostLoad() failed: %v", err)
	}
	if err := snap.Validate(); err != nil {
		t.Fatalf("Validate() failed: %v", err)
	}
	if snap.SchemaID != HostLoadSnapshotSchemaID {
		t.Fatalf("schema_id = %q, want %q", snap.SchemaID, HostLoadSnapshotSchemaID)
	}
	if snap.Platform != CurrentPlatform() {
		t.Fatalf("platform = %q, want %q", snap.Platform, CurrentPlatform())
	}
	if !snap.HasAnyObservation() {
		t.Fatal("expected at least one observation")
	}
	if snap.CPU.LogicalCPUs == nil || *snap.CPU.LogicalCPUs == 0 {
		t.Fatalf("expected positive logical_cpus, got %v", snap.CPU.LogicalCPUs)
	}
	if snap.Memory.TotalBytes == nil || *snap.Memory.TotalBytes == 0 {
		t.Fatalf("expected positive memory.total_bytes, got %v", snap.Memory.TotalBytes)
	}
}
