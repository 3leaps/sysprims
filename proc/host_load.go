// SPDX-License-Identifier: MIT OR Apache-2.0

package proc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/3leaps/sysprims/syserror"
)

// HostMemoryAvailableBasis names the kernel metric backing HostLoadMemory.AvailableBytes.
type HostMemoryAvailableBasis string

const (
	HostMemoryAvailableBasisLinuxMeminfo HostMemoryAvailableBasis = "linux_meminfo_mem_available"
	HostMemoryAvailableBasisWindowsAvail HostMemoryAvailableBasis = "windows_avail_phys"
)

// HostLoadWarningField is the closed vocabulary of fields that may emit a HostLoadWarning.
type HostLoadWarningField string

const (
	HostLoadFieldCPULogicalCPUs           HostLoadWarningField = "cpu.logical_cpus"
	HostLoadFieldCPULoadAvg               HostLoadWarningField = "cpu.load_avg"
	HostLoadFieldMemoryTotalBytes         HostLoadWarningField = "memory.total_bytes"
	HostLoadFieldMemoryAvailableBytes     HostLoadWarningField = "memory.available_bytes"
	HostLoadFieldPressureMemoryLevel      HostLoadWarningField = "pressure.memory_level"
	HostLoadFieldPressureMemoryLoadPct    HostLoadWarningField = "pressure.memory_load_pct"
	HostLoadFieldPressurePSI              HostLoadWarningField = "pressure.psi"
	HostLoadFieldPressurePSICPU           HostLoadWarningField = "pressure.psi.cpu"
	HostLoadFieldPressurePSIMemory        HostLoadWarningField = "pressure.psi.memory"
	HostLoadFieldPressurePSIIO            HostLoadWarningField = "pressure.psi.io"
	HostLoadFieldCgroup                   HostLoadWarningField = "cgroup"
	HostLoadFieldCgroupCPUMax             HostLoadWarningField = "cgroup.cpu_max"
	HostLoadFieldCgroupMemoryMaxBytes     HostLoadWarningField = "cgroup.memory_max_bytes"
	HostLoadFieldCgroupMemoryCurrentBytes HostLoadWarningField = "cgroup.memory_current_bytes"
)

func isValidHostLoadWarningField(f HostLoadWarningField) bool {
	switch f {
	case HostLoadFieldCPULogicalCPUs,
		HostLoadFieldCPULoadAvg,
		HostLoadFieldMemoryTotalBytes,
		HostLoadFieldMemoryAvailableBytes,
		HostLoadFieldPressureMemoryLevel,
		HostLoadFieldPressureMemoryLoadPct,
		HostLoadFieldPressurePSI,
		HostLoadFieldPressurePSICPU,
		HostLoadFieldPressurePSIMemory,
		HostLoadFieldPressurePSIIO,
		HostLoadFieldCgroup,
		HostLoadFieldCgroupCPUMax,
		HostLoadFieldCgroupMemoryMaxBytes,
		HostLoadFieldCgroupMemoryCurrentBytes:
		return true
	default:
		return false
	}
}

// HostLoadWarningReason is the closed vocabulary of diagnostic reasons in HostLoadWarning.
type HostLoadWarningReason string

const (
	HostLoadReasonPermissionDenied   HostLoadWarningReason = "permission_denied"
	HostLoadReasonUnavailable        HostLoadWarningReason = "unavailable"
	HostLoadReasonMalformed          HostLoadWarningReason = "malformed"
	HostLoadReasonOutOfRange         HostLoadWarningReason = "out_of_range"
	HostLoadReasonScopeUnresolved    HostLoadWarningReason = "scope_unresolved"
	HostLoadReasonUnsupportedBackend HostLoadWarningReason = "unsupported_backend"
)

func isValidHostLoadWarningReason(r HostLoadWarningReason) bool {
	switch r {
	case HostLoadReasonPermissionDenied,
		HostLoadReasonUnavailable,
		HostLoadReasonMalformed,
		HostLoadReasonOutOfRange,
		HostLoadReasonScopeUnresolved,
		HostLoadReasonUnsupportedBackend:
		return true
	default:
		return false
	}
}

// HostLoadWarning records a path-free diagnostic for a failed or inconsistent host-load field.
type HostLoadWarning struct {
	Field  HostLoadWarningField  `json:"field"`
	Reason HostLoadWarningReason `json:"reason"`
}

// HostLoadAvg holds 1-, 5-, and 15-minute Unix scheduler load averages.
type HostLoadAvg struct {
	One     float64 `json:"one"`
	Five    float64 `json:"five"`
	Fifteen float64 `json:"fifteen"`
}

// HostLoadCPU holds host logical CPU count and scheduler load average observations.
type HostLoadCPU struct {
	LogicalCPUs *uint32      `json:"logical_cpus"`
	LoadAvg     *HostLoadAvg `json:"load_avg"`
}

// HostLoadMemory holds host physical memory observations.
//
// Wire JSON encodes TotalBytes and AvailableBytes as canonical unsigned 64-bit
// decimal strings to preserve lossless precision across JavaScript and JSON.
type HostLoadMemory struct {
	TotalBytes     *uint64                   `json:"-"`
	AvailableBytes *uint64                   `json:"-"`
	AvailableBasis *HostMemoryAvailableBasis `json:"-"`
}

type wireHostLoadMemory struct {
	TotalBytes     *string                   `json:"total_bytes"`
	AvailableBytes *string                   `json:"available_bytes"`
	AvailableBasis *HostMemoryAvailableBasis `json:"available_basis"`
}

func (m HostLoadMemory) MarshalJSON() ([]byte, error) {
	var tot, avail *string
	if m.TotalBytes != nil {
		s := strconv.FormatUint(*m.TotalBytes, 10)
		tot = &s
	}
	if m.AvailableBytes != nil {
		s := strconv.FormatUint(*m.AvailableBytes, 10)
		avail = &s
	}
	return json.Marshal(wireHostLoadMemory{
		TotalBytes:     tot,
		AvailableBytes: avail,
		AvailableBasis: m.AvailableBasis,
	})
}

func (m *HostLoadMemory) UnmarshalJSON(data []byte) error {
	reqKeys, err := requireExactJSONKeys(data, "total_bytes", "available_bytes", "available_basis")
	if err != nil {
		return err
	}
	_ = reqKeys
	var w wireHostLoadMemory
	if err := decodeStrictJSON(data, &w); err != nil {
		return err
	}
	var tot *uint64
	if w.TotalBytes != nil {
		v, pErr := parseCanonicalU64Decimal(*w.TotalBytes)
		if pErr != "" {
			return fmt.Errorf("invalid memory.total_bytes")
		}
		tot = &v
	}
	var avail *uint64
	if w.AvailableBytes != nil {
		v, pErr := parseCanonicalU64Decimal(*w.AvailableBytes)
		if pErr != "" {
			return fmt.Errorf("invalid memory.available_bytes")
		}
		avail = &v
	}
	if w.AvailableBasis != nil {
		switch *w.AvailableBasis {
		case HostMemoryAvailableBasisLinuxMeminfo, HostMemoryAvailableBasisWindowsAvail:
		default:
			return fmt.Errorf("invalid memory.available_basis")
		}
	}
	m.TotalBytes = tot
	m.AvailableBytes = avail
	m.AvailableBasis = w.AvailableBasis
	return nil
}

// HostPSIStall holds Linux PSI stall window percentages and cumulative microseconds.
type HostPSIStall struct {
	Avg10   float64 `json:"-"`
	Avg60   float64 `json:"-"`
	Avg300  float64 `json:"-"`
	TotalUS uint64  `json:"-"`
}

type wireHostPSIStall struct {
	Avg10   float64 `json:"avg10"`
	Avg60   float64 `json:"avg60"`
	Avg300  float64 `json:"avg300"`
	TotalUS string  `json:"total_us"`
}

func (s HostPSIStall) MarshalJSON() ([]byte, error) {
	return json.Marshal(wireHostPSIStall{
		Avg10:   s.Avg10,
		Avg60:   s.Avg60,
		Avg300:  s.Avg300,
		TotalUS: strconv.FormatUint(s.TotalUS, 10),
	})
}

func (s *HostPSIStall) UnmarshalJSON(data []byte) error {
	if _, err := requireExactJSONKeys(data, "avg10", "avg60", "avg300", "total_us"); err != nil {
		return err
	}
	var w wireHostPSIStall
	if err := decodeStrictJSON(data, &w); err != nil {
		return err
	}
	v, r := parseCanonicalU64Decimal(w.TotalUS)
	if r != "" {
		return fmt.Errorf("invalid total_us")
	}
	s.Avg10 = w.Avg10
	s.Avg60 = w.Avg60
	s.Avg300 = w.Avg300
	s.TotalUS = v
	return nil
}

// HostPSICPUResource holds Linux system CPU PSI ("some" only; compatibility "full" omitted).
type HostPSICPUResource struct {
	Some HostPSIStall `json:"some"`
}

// HostPSIResource holds Linux system memory or I/O PSI ("some" required, "full" nullable).
type HostPSIResource struct {
	Some HostPSIStall  `json:"some"`
	Full *HostPSIStall `json:"full"`
}

// HostPSI holds Linux system-wide Pressure Stall Information (/proc/pressure/{cpu,memory,io}).
type HostPSI struct {
	CPU    *HostPSICPUResource `json:"cpu"`
	Memory *HostPSIResource    `json:"memory"`
	IO     *HostPSIResource    `json:"io"`
}

// HostLoadPressure holds host memory pressure and Linux PSI observations.
type HostLoadPressure struct {
	MemoryLevel   *HostMemoryPressureLevel `json:"memory_level"`
	MemoryLoadPct *float64                 `json:"memory_load_pct"`
	PSI           *HostPSI                 `json:"psi"`
}

// HostCgroupLimit represents either "max" (Unlimited=true) or a finite uint64 limit.
type HostCgroupLimit struct {
	Unlimited bool
	Value     uint64
}

func (l HostCgroupLimit) MarshalJSON() ([]byte, error) {
	if l.Unlimited {
		return []byte(`"max"`), nil
	}
	return json.Marshal(strconv.FormatUint(l.Value, 10))
}

func (l *HostCgroupLimit) UnmarshalJSON(data []byte) error {
	var s string
	if err := decodeStrictJSON(data, &s); err != nil {
		return err
	}
	if s == "max" {
		l.Unlimited = true
		l.Value = 0
		return nil
	}
	v, r := parseCanonicalU64Decimal(s)
	if r != "" {
		return fmt.Errorf("expected 'max' or canonical u64 decimal string")
	}
	l.Unlimited = false
	l.Value = v
	return nil
}

// HostCgroupCPUMax holds Linux cgroup v2 cpu.max quota and positive period in microseconds.
type HostCgroupCPUMax struct {
	QuotaUS  HostCgroupLimit `json:"-"`
	PeriodUS uint64          `json:"-"`
}

type wireHostCgroupCPUMax struct {
	QuotaUS  HostCgroupLimit `json:"quota_us"`
	PeriodUS string          `json:"period_us"`
}

func (c HostCgroupCPUMax) MarshalJSON() ([]byte, error) {
	return json.Marshal(wireHostCgroupCPUMax{
		QuotaUS:  c.QuotaUS,
		PeriodUS: strconv.FormatUint(c.PeriodUS, 10),
	})
}

func (c *HostCgroupCPUMax) UnmarshalJSON(data []byte) error {
	if _, err := requireExactJSONKeys(data, "quota_us", "period_us"); err != nil {
		return err
	}
	var w wireHostCgroupCPUMax
	if err := decodeStrictJSON(data, &w); err != nil {
		return err
	}
	period, r := parseCanonicalU64Decimal(w.PeriodUS)
	if r != "" || period == 0 {
		return fmt.Errorf("period_us must be positive canonical u64 decimal string")
	}
	c.QuotaUS = w.QuotaUS
	c.PeriodUS = period
	return nil
}

// HostCgroupV2 holds the calling process's local Linux cgroup v2 limits and usage.
type HostCgroupV2 struct {
	Version            int               `json:"-"`
	Scope              string            `json:"-"`
	CPUMax             *HostCgroupCPUMax `json:"-"`
	MemoryMaxBytes     *HostCgroupLimit  `json:"-"`
	MemoryCurrentBytes *uint64           `json:"-"`
}

type wireHostCgroupV2 struct {
	Version            int               `json:"version"`
	Scope              string            `json:"scope"`
	CPUMax             *HostCgroupCPUMax `json:"cpu_max"`
	MemoryMaxBytes     *HostCgroupLimit  `json:"memory_max_bytes"`
	MemoryCurrentBytes *string           `json:"memory_current_bytes"`
}

func (c HostCgroupV2) MarshalJSON() ([]byte, error) {
	var cur *string
	if c.MemoryCurrentBytes != nil {
		s := strconv.FormatUint(*c.MemoryCurrentBytes, 10)
		cur = &s
	}
	return json.Marshal(wireHostCgroupV2{
		Version:            c.Version,
		Scope:              c.Scope,
		CPUMax:             c.CPUMax,
		MemoryMaxBytes:     c.MemoryMaxBytes,
		MemoryCurrentBytes: cur,
	})
}

func (c *HostCgroupV2) UnmarshalJSON(data []byte) error {
	if _, err := requireExactJSONKeys(data, "version", "scope", "cpu_max", "memory_max_bytes", "memory_current_bytes"); err != nil {
		return err
	}
	var w wireHostCgroupV2
	if err := decodeStrictJSON(data, &w); err != nil {
		return err
	}
	var cur *uint64
	if w.MemoryCurrentBytes != nil {
		v, r := parseCanonicalU64Decimal(*w.MemoryCurrentBytes)
		if r != "" {
			return fmt.Errorf("invalid cgroup.memory_current_bytes")
		}
		cur = &v
	}
	c.Version = w.Version
	c.Scope = w.Scope
	c.CPUMax = w.CPUMax
	c.MemoryMaxBytes = w.MemoryMaxBytes
	c.MemoryCurrentBytes = cur
	return nil
}

// HostLoadSnapshot is the read-only host load, memory, pressure, and cgroup v2 record (host-load-snapshot/v1).
type HostLoadSnapshot struct {
	SchemaID  string            `json:"schema_id"`
	Timestamp string            `json:"timestamp"`
	Platform  string            `json:"platform"`
	CPU       HostLoadCPU       `json:"cpu"`
	Memory    HostLoadMemory    `json:"memory"`
	Pressure  HostLoadPressure  `json:"pressure"`
	Cgroup    *HostCgroupV2     `json:"cgroup"`
	Warnings  []HostLoadWarning `json:"warnings"`
}

// HostLoad captures a single read-only, zero-fork, zero-sleep host load and pressure snapshot.
//
// Returns a partial *HostLoadSnapshot with structured Warnings when at least
// one observation succeeds, or a typed *syserror.Error (ErrSystem, or
// ErrNotSupported on unrecognized OSes) when no observation succeeds.
func HostLoad() (*HostLoadSnapshot, error) {
	return collectLiveHostLoad(nowRFC3339())
}

// Validate checks semantic and schema-level invariants on s.
func (s *HostLoadSnapshot) Validate() error {
	if s == nil {
		return syserror.InvalidArgument("snapshot must not be nil")
	}
	if s.SchemaID != HostLoadSnapshotSchemaID {
		return syserror.InvalidArgument(fmt.Sprintf("unexpected schema_id %q, expected %q", s.SchemaID, HostLoadSnapshotSchemaID))
	}
	if strings.TrimSpace(s.Timestamp) == "" {
		return syserror.InvalidArgument("timestamp must not be empty")
	}
	if strings.TrimSpace(s.Platform) == "" {
		return syserror.InvalidArgument("platform must not be empty")
	}
	if s.CPU.LogicalCPUs != nil && *s.CPU.LogicalCPUs == 0 {
		return syserror.InvalidArgument("cpu.logical_cpus must be >= 1")
	}
	if s.CPU.LoadAvg != nil {
		for _, pair := range []struct {
			name string
			v    float64
		}{
			{"one", s.CPU.LoadAvg.One},
			{"five", s.CPU.LoadAvg.Five},
			{"fifteen", s.CPU.LoadAvg.Fifteen},
		} {
			if math.IsNaN(pair.v) || math.IsInf(pair.v, 0) || pair.v < 0 {
				return syserror.InvalidArgument("cpu.load_avg." + pair.name + " must be finite and >= 0")
			}
		}
	}
	if (s.Memory.AvailableBytes == nil) != (s.Memory.AvailableBasis == nil) {
		return syserror.InvalidArgument("memory.available_bytes and memory.available_basis must either both be null or both be set")
	}
	if s.Memory.AvailableBasis != nil {
		switch *s.Memory.AvailableBasis {
		case HostMemoryAvailableBasisLinuxMeminfo, HostMemoryAvailableBasisWindowsAvail:
		default:
			return syserror.InvalidArgument("invalid memory.available_basis")
		}
	}
	if s.Memory.TotalBytes != nil && s.Memory.AvailableBytes != nil && *s.Memory.AvailableBytes > *s.Memory.TotalBytes {
		return syserror.InvalidArgument("memory.available_bytes must not exceed memory.total_bytes")
	}
	if s.Pressure.MemoryLevel != nil {
		switch *s.Pressure.MemoryLevel {
		case HostMemoryPressureNormal, HostMemoryPressureWarn, HostMemoryPressureCritical:
		default:
			return syserror.InvalidArgument("invalid pressure.memory_level")
		}
	}
	if s.Pressure.MemoryLoadPct != nil {
		v := *s.Pressure.MemoryLoadPct
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
			return syserror.InvalidArgument("pressure.memory_load_pct must be finite in [0, 100]")
		}
	}
	if s.Pressure.PSI != nil {
		psi := s.Pressure.PSI
		if psi.CPU == nil && psi.Memory == nil && psi.IO == nil {
			return syserror.InvalidArgument("pressure.psi must be null when all resources are null")
		}
		if psi.CPU != nil {
			if err := validatePSIStall(psi.CPU.Some, "pressure.psi.cpu.some"); err != nil {
				return err
			}
		}
		if psi.Memory != nil {
			if err := validatePSIStall(psi.Memory.Some, "pressure.psi.memory.some"); err != nil {
				return err
			}
			if psi.Memory.Full != nil {
				if err := validatePSIStall(*psi.Memory.Full, "pressure.psi.memory.full"); err != nil {
					return err
				}
			}
		}
		if psi.IO != nil {
			if err := validatePSIStall(psi.IO.Some, "pressure.psi.io.some"); err != nil {
				return err
			}
			if psi.IO.Full != nil {
				if err := validatePSIStall(*psi.IO.Full, "pressure.psi.io.full"); err != nil {
					return err
				}
			}
		}
	}
	if s.Cgroup != nil {
		if s.Cgroup.Version != 2 || s.Cgroup.Scope != "current_cgroup" {
			return syserror.InvalidArgument("cgroup must have version=2 and scope=current_cgroup")
		}
		if s.Cgroup.CPUMax != nil && s.Cgroup.CPUMax.PeriodUS == 0 {
			return syserror.InvalidArgument("cgroup.cpu_max.period_us must be >= 1")
		}
	}
	if s.Warnings == nil {
		return syserror.InvalidArgument("warnings must be a JSON array")
	}
	for _, w := range s.Warnings {
		if !isValidHostLoadWarningField(w.Field) || !isValidHostLoadWarningReason(w.Reason) {
			return syserror.InvalidArgument("invalid warning field or reason")
		}
	}
	return nil
}

// HasAnyObservation reports whether at least one concrete host or cgroup measurement succeeded.
func (s *HostLoadSnapshot) HasAnyObservation() bool {
	if s == nil {
		return false
	}
	return s.CPU.LogicalCPUs != nil ||
		s.CPU.LoadAvg != nil ||
		s.Memory.TotalBytes != nil ||
		s.Memory.AvailableBytes != nil ||
		s.Pressure.MemoryLevel != nil ||
		s.Pressure.MemoryLoadPct != nil ||
		(s.Pressure.PSI != nil && (s.Pressure.PSI.CPU != nil || s.Pressure.PSI.Memory != nil || s.Pressure.PSI.IO != nil)) ||
		(s.Cgroup != nil && (s.Cgroup.CPUMax != nil || s.Cgroup.MemoryMaxBytes != nil || s.Cgroup.MemoryCurrentBytes != nil))
}

func validatePSIStall(stall HostPSIStall, label string) error {
	for _, pair := range []struct {
		name string
		v    float64
	}{
		{"avg10", stall.Avg10},
		{"avg60", stall.Avg60},
		{"avg300", stall.Avg300},
	} {
		if math.IsNaN(pair.v) || math.IsInf(pair.v, 0) || pair.v < 0 || pair.v > 100 {
			return syserror.InvalidArgument(label + "." + pair.name + " must be finite in [0, 100]")
		}
	}
	return nil
}

// ParseHostLoadSnapshotJSON strictly decodes and validates a host-load-snapshot/v1 JSON payload.
func ParseHostLoadSnapshotJSON(raw []byte) (*HostLoadSnapshot, error) {
	topMap, err := requireExactJSONKeys(
		raw,
		"schema_id", "timestamp", "platform", "cpu", "memory", "pressure", "cgroup", "warnings",
	)
	if err != nil {
		return nil, syserror.InvalidArgument("invalid host-load-snapshot JSON: " + err.Error())
	}
	if _, err := requireExactJSONKeys(topMap["cpu"], "logical_cpus", "load_avg"); err != nil {
		return nil, syserror.InvalidArgument("invalid cpu object: " + err.Error())
	}
	var cpuMap map[string]json.RawMessage
	if err := json.Unmarshal(topMap["cpu"], &cpuMap); err == nil && !isNullRawJSON(cpuMap["load_avg"]) {
		if _, err := requireExactJSONKeys(cpuMap["load_avg"], "one", "five", "fifteen"); err != nil {
			return nil, syserror.InvalidArgument("invalid cpu.load_avg object: " + err.Error())
		}
	}
	if _, err := requireExactJSONKeys(topMap["pressure"], "memory_level", "memory_load_pct", "psi"); err != nil {
		return nil, syserror.InvalidArgument("invalid pressure object: " + err.Error())
	}
	var presMap map[string]json.RawMessage
	if err := json.Unmarshal(topMap["pressure"], &presMap); err == nil && !isNullRawJSON(presMap["psi"]) {
		psiMap, err := requireExactJSONKeys(presMap["psi"], "cpu", "memory", "io")
		if err != nil {
			return nil, syserror.InvalidArgument("invalid pressure.psi object: " + err.Error())
		}
		if !isNullRawJSON(psiMap["cpu"]) {
			if _, err := requireExactJSONKeys(psiMap["cpu"], "some"); err != nil {
				return nil, syserror.InvalidArgument("invalid pressure.psi.cpu object: " + err.Error())
			}
		}
		for _, k := range []string{"memory", "io"} {
			if !isNullRawJSON(psiMap[k]) {
				if _, err := requireExactJSONKeys(psiMap[k], "some", "full"); err != nil {
					return nil, syserror.InvalidArgument("invalid pressure.psi." + k + " object: " + err.Error())
				}
			}
		}
	}

	var snap HostLoadSnapshot
	if err := decodeStrictJSON(raw, &snap); err != nil {
		return nil, syserror.InvalidArgument("invalid host-load-snapshot JSON: " + err.Error())
	}
	if err := snap.Validate(); err != nil {
		return nil, err
	}
	return &snap, nil
}

func isNullRawJSON(raw json.RawMessage) bool {
	return len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON tokens")
	}
	return nil
}

func requireExactJSONKeys(data []byte, required ...string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := decodeStrictJSON(data, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	if len(m) != len(required) {
		return nil, fmt.Errorf("expected %d keys, got %d", len(required), len(m))
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, fmt.Errorf("missing required key %q", k)
		}
	}
	return m, nil
}

// ============================================================================
// Pure Cross-Platform Parsers & Assemblers
// ============================================================================

type rawHostSourceKind int

const (
	rawErrPermissionDenied rawHostSourceKind = iota + 1
	rawErrNotFound
	rawErrUnsupported
	rawErrOther
)

type rawHostSourceError struct {
	kind  rawHostSourceKind
	errno int32
}

func (e *rawHostSourceError) warningReason() HostLoadWarningReason {
	switch e.kind {
	case rawErrPermissionDenied:
		return HostLoadReasonPermissionDenied
	case rawErrUnsupported:
		return HostLoadReasonUnsupportedBackend
	default:
		return HostLoadReasonUnavailable
	}
}

func parseCanonicalU64Decimal(raw string) (uint64, HostLoadWarningReason) {
	if len(raw) == 0 {
		return 0, HostLoadReasonMalformed
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, HostLoadReasonMalformed
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, HostLoadReasonMalformed
		}
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, HostLoadReasonOutOfRange
	}
	return v, ""
}

func parseCanonicalU32Decimal(raw string) (uint32, HostLoadWarningReason) {
	v, r := parseCanonicalU64Decimal(raw)
	if r != "" {
		return 0, r
	}
	if v > math.MaxUint32 {
		return 0, HostLoadReasonOutOfRange
	}
	return uint32(v), "" // #nosec G115 -- checked <= MaxUint32
}

func parseLinuxCPUOnlineList(text string) (uint32, HostLoadWarningReason) {
	trimmed := strings.TrimRight(text, "\r\n")
	if trimmed == "" {
		return 0, HostLoadReasonMalformed
	}
	var total uint64
	var hasPrev bool
	var prevEnd uint32
	for _, part := range strings.Split(trimmed, ",") {
		if part == "" {
			return 0, HostLoadReasonMalformed
		}
		var start, end uint32
		if a, b, hasDash := strings.Cut(part, "-"); hasDash {
			s, r1 := parseCanonicalU32Decimal(a)
			if r1 != "" {
				return 0, r1
			}
			e, r2 := parseCanonicalU32Decimal(b)
			if r2 != "" {
				return 0, r2
			}
			if s > e {
				return 0, HostLoadReasonMalformed
			}
			start, end = s, e
		} else {
			s, r := parseCanonicalU32Decimal(part)
			if r != "" {
				return 0, r
			}
			start, end = s, s
		}
		if hasPrev && start <= prevEnd {
			return 0, HostLoadReasonMalformed
		}
		span := uint64(end) - uint64(start) + 1
		total += span
		if total > math.MaxUint32 {
			return 0, HostLoadReasonOutOfRange
		}
		prevEnd = end
		hasPrev = true
	}
	if total == 0 {
		return 0, HostLoadReasonMalformed
	}
	return uint32(total), "" // #nosec G115 -- checked <= MaxUint32
}

func parseLinuxLoadAvg(text string) (HostLoadAvg, HostLoadWarningReason) {
	fields := strings.Fields(text)
	if len(fields) < 3 {
		return HostLoadAvg{}, HostLoadReasonMalformed
	}
	parseOne := func(tok string) (float64, bool) {
		v, err := strconv.ParseFloat(tok, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return 0, false
		}
		return v, true
	}
	one, ok1 := parseOne(fields[0])
	five, ok2 := parseOne(fields[1])
	fifteen, ok3 := parseOne(fields[2])
	if !ok1 || !ok2 || !ok3 {
		return HostLoadAvg{}, HostLoadReasonMalformed
	}
	return HostLoadAvg{One: one, Five: five, Fifteen: fifteen}, ""
}

func parseLinuxMeminfo(text string) (*uint64, HostLoadWarningReason, *uint64, HostLoadWarningReason) {
	parseKB := func(rest string) (uint64, HostLoadWarningReason) {
		toks := strings.Fields(rest)
		if len(toks) != 2 || toks[1] != "kB" {
			return 0, HostLoadReasonMalformed
		}
		kb, r := parseCanonicalU64Decimal(toks[0])
		if r != "" {
			return 0, r
		}
		if kb > math.MaxUint64/1024 {
			return 0, HostLoadReasonOutOfRange
		}
		return kb * 1024, ""
	}

	var sawTotal, sawAvail bool
	var totalVal, availVal uint64
	var totalWarn, availWarn HostLoadWarningReason

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			if sawTotal {
				totalWarn = HostLoadReasonMalformed
			} else {
				sawTotal = true
				totalVal, totalWarn = parseKB(rest)
			}
		} else if rest, ok := strings.CutPrefix(line, "MemAvailable:"); ok {
			if sawAvail {
				availWarn = HostLoadReasonMalformed
			} else {
				sawAvail = true
				availVal, availWarn = parseKB(rest)
			}
		}
	}

	var outTotal, outAvail *uint64
	if !sawTotal {
		totalWarn = HostLoadReasonUnavailable
	} else if totalWarn == "" {
		v := totalVal
		outTotal = &v
	}
	if !sawAvail {
		availWarn = HostLoadReasonUnavailable
	} else if availWarn == "" {
		v := availVal
		outAvail = &v
	}
	if outTotal != nil && outAvail != nil && *outAvail > *outTotal {
		outAvail = nil
		availWarn = HostLoadReasonOutOfRange
	}
	return outTotal, totalWarn, outAvail, availWarn
}

func parsePSIStallTokens(tokens []string) (HostPSIStall, HostLoadWarningReason) {
	var saw10, saw60, saw300, sawTotal bool
	var out HostPSIStall

	parsePct := func(raw string) (float64, HostLoadWarningReason) {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, HostLoadReasonMalformed
		}
		if v < 0 || v > 100 {
			return 0, HostLoadReasonOutOfRange
		}
		return v, ""
	}

	for _, tok := range tokens {
		k, v, hasEq := strings.Cut(tok, "=")
		if !hasEq {
			return HostPSIStall{}, HostLoadReasonMalformed
		}
		switch k {
		case "avg10":
			if saw10 {
				return HostPSIStall{}, HostLoadReasonMalformed
			}
			val, r := parsePct(v)
			if r != "" {
				return HostPSIStall{}, r
			}
			saw10 = true
			out.Avg10 = val
		case "avg60":
			if saw60 {
				return HostPSIStall{}, HostLoadReasonMalformed
			}
			val, r := parsePct(v)
			if r != "" {
				return HostPSIStall{}, r
			}
			saw60 = true
			out.Avg60 = val
		case "avg300":
			if saw300 {
				return HostPSIStall{}, HostLoadReasonMalformed
			}
			val, r := parsePct(v)
			if r != "" {
				return HostPSIStall{}, r
			}
			saw300 = true
			out.Avg300 = val
		case "total":
			if sawTotal {
				return HostPSIStall{}, HostLoadReasonMalformed
			}
			val, r := parseCanonicalU64Decimal(v)
			if r != "" {
				return HostPSIStall{}, r
			}
			sawTotal = true
			out.TotalUS = val
		default:
			if k == "" || v == "" {
				return HostPSIStall{}, HostLoadReasonMalformed
			}
		}
	}

	if !saw10 || !saw60 || !saw300 || !sawTotal {
		return HostPSIStall{}, HostLoadReasonMalformed
	}
	return out, ""
}

func parseLinuxPSIResource(text string) (HostPSIStall, *HostPSIStall, HostLoadWarningReason) {
	var sawSome, sawFull bool
	var some HostPSIStall
	var full *HostPSIStall

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		toks := strings.Fields(trimmed)
		if len(toks) == 0 {
			return HostPSIStall{}, nil, HostLoadReasonMalformed
		}
		switch toks[0] {
		case "some":
			if sawSome {
				return HostPSIStall{}, nil, HostLoadReasonMalformed
			}
			s, r := parsePSIStallTokens(toks[1:])
			if r != "" {
				return HostPSIStall{}, nil, r
			}
			sawSome = true
			some = s
		case "full":
			if sawFull {
				return HostPSIStall{}, nil, HostLoadReasonMalformed
			}
			f, r := parsePSIStallTokens(toks[1:])
			if r != "" {
				return HostPSIStall{}, nil, r
			}
			sawFull = true
			full = &f
		default:
			for _, tok := range toks[1:] {
				if !strings.Contains(tok, "=") {
					return HostPSIStall{}, nil, HostLoadReasonMalformed
				}
			}
		}
	}

	if !sawSome {
		return HostPSIStall{}, nil, HostLoadReasonMalformed
	}
	return some, full, ""
}

func isSafeAbsCgroupPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) || strings.HasSuffix(p, " (deleted)") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func normalizeAbsPath(p string) string {
	var segs []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return "/"
	}
	return "/" + strings.Join(segs, "/")
}

func parseProcSelfCgroupV2(text string) (path string, v1Only bool, reason HostLoadWarningReason) {
	if strings.TrimSpace(text) == "" {
		return "", false, HostLoadReasonMalformed
	}
	var sawUnified, sawAny bool
	var unifiedPath string

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[0] == "" {
			return "", false, HostLoadReasonMalformed
		}
		for i := 0; i < len(parts[0]); i++ {
			if parts[0][i] < '0' || parts[0][i] > '9' {
				return "", false, HostLoadReasonMalformed
			}
		}
		sawAny = true
		if parts[0] == "0" && parts[1] == "" {
			if sawUnified {
				return "", false, HostLoadReasonMalformed
			}
			if !isSafeAbsCgroupPath(parts[2]) {
				return "", false, HostLoadReasonScopeUnresolved
			}
			sawUnified = true
			unifiedPath = normalizeAbsPath(parts[2])
		}
	}

	if !sawAny {
		return "", false, HostLoadReasonMalformed
	}
	if !sawUnified {
		return "", true, ""
	}
	return unifiedPath, false, ""
}

func unescapeMountinfoField(raw string) (string, HostLoadWarningReason) {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '\\' {
			if i+3 >= len(raw) {
				return "", HostLoadReasonMalformed
			}
			d1, d2, d3 := raw[i+1], raw[i+2], raw[i+3]
			if d1 < '0' || d1 > '3' || d2 < '0' || d2 > '7' || d3 < '0' || d3 > '7' {
				return "", HostLoadReasonMalformed
			}
			val := ((d1 - '0') << 6) | ((d2 - '0') << 3) | (d3 - '0')
			if val == 0 {
				return "", HostLoadReasonMalformed
			}
			out = append(out, val)
			i += 4
		} else {
			out = append(out, raw[i])
			i++
		}
	}
	return string(out), ""
}

func resolveCgroupV2Dir(selfCgroupPath, mountinfoText string) (string, HostLoadWarningReason) {
	var candidates []string
	sawCgroup2 := false

	for _, line := range strings.Split(mountinfoText, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lhs, rhs, hasSep := strings.Cut(line, " - ")
		if !hasSep {
			continue
		}
		lfields := strings.Fields(lhs)
		rfields := strings.Fields(rhs)
		if len(lfields) < 6 || len(rfields) < 2 || rfields[0] != "cgroup2" {
			continue
		}
		sawCgroup2 = true
		mountRoot, r1 := unescapeMountinfoField(lfields[3])
		if r1 != "" {
			return "", r1
		}
		mountPoint, r2 := unescapeMountinfoField(lfields[4])
		if r2 != "" {
			return "", r2
		}
		if !isSafeAbsCgroupPath(mountRoot) || !isSafeAbsCgroupPath(mountPoint) {
			return "", HostLoadReasonScopeUnresolved
		}
		normRoot := normalizeAbsPath(mountRoot)
		normMP := normalizeAbsPath(mountPoint)

		var rel string
		matched := false
		if normRoot == "/" {
			rel = strings.TrimPrefix(selfCgroupPath, "/")
			matched = true
		} else if selfCgroupPath == normRoot {
			rel = ""
			matched = true
		} else if rest, ok := strings.CutPrefix(selfCgroupPath, normRoot+"/"); ok {
			rel = rest
			matched = true
		}

		if matched {
			var resolved string
			if rel == "" {
				resolved = normMP
			} else if normMP == "/" {
				resolved = "/" + rel
			} else {
				resolved = normMP + "/" + rel
			}
			exists := false
			for _, c := range candidates {
				if c == resolved {
					exists = true
					break
				}
			}
			if !exists {
				candidates = append(candidates, resolved)
			}
		}
	}

	if !sawCgroup2 {
		return "", HostLoadReasonUnavailable
	}
	if len(candidates) != 1 {
		return "", HostLoadReasonScopeUnresolved
	}
	return candidates[0], ""
}

func parseCgroupCPUMax(text string) (*HostCgroupCPUMax, HostLoadWarningReason) {
	toks := strings.Fields(text)
	if len(toks) != 2 {
		return nil, HostLoadReasonMalformed
	}
	var quota HostCgroupLimit
	if toks[0] == "max" {
		quota = HostCgroupLimit{Unlimited: true}
	} else {
		q, r := parseCanonicalU64Decimal(toks[0])
		if r != "" {
			return nil, r
		}
		quota = HostCgroupLimit{Value: q}
	}
	period, r := parseCanonicalU64Decimal(toks[1])
	if r != "" {
		return nil, r
	}
	if period == 0 {
		return nil, HostLoadReasonOutOfRange
	}
	return &HostCgroupCPUMax{QuotaUS: quota, PeriodUS: period}, ""
}

func parseCgroupMemoryMax(text string) (*HostCgroupLimit, HostLoadWarningReason) {
	toks := strings.Fields(text)
	if len(toks) != 1 {
		return nil, HostLoadReasonMalformed
	}
	if toks[0] == "max" {
		return &HostCgroupLimit{Unlimited: true}, ""
	}
	v, r := parseCanonicalU64Decimal(toks[0])
	if r != "" {
		return nil, r
	}
	return &HostCgroupLimit{Value: v}, ""
}

func parseCgroupMemoryCurrent(text string) (*uint64, HostLoadWarningReason) {
	toks := strings.Fields(text)
	if len(toks) != 1 {
		return nil, HostLoadReasonMalformed
	}
	v, r := parseCanonicalU64Decimal(toks[0])
	if r != "" {
		return nil, r
	}
	return &v, ""
}

func parseMacOSLoadAvgBytes(raw []byte) (*HostLoadAvg, HostLoadWarningReason) {
	if len(raw) != 24 {
		return nil, HostLoadReasonMalformed
	}
	ld0 := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24
	ld1 := uint32(raw[4]) | uint32(raw[5])<<8 | uint32(raw[6])<<16 | uint32(raw[7])<<24
	ld2 := uint32(raw[8]) | uint32(raw[9])<<8 | uint32(raw[10])<<16 | uint32(raw[11])<<24
	fscaleU := uint64(raw[16]) | uint64(raw[17])<<8 | uint64(raw[18])<<16 | uint64(raw[19])<<24 |
		uint64(raw[20])<<32 | uint64(raw[21])<<40 | uint64(raw[22])<<48 | uint64(raw[23])<<56
	fscale := int64(fscaleU) // #nosec G115 -- signed 64-bit fscale field in Darwin struct loadavg
	if fscale <= 0 {
		return nil, HostLoadReasonMalformed
	}
	scale := float64(fscale)
	one := float64(ld0) / scale
	five := float64(ld1) / scale
	fifteen := float64(ld2) / scale
	if math.IsNaN(one) || math.IsInf(one, 0) || math.IsNaN(five) || math.IsInf(five, 0) || math.IsNaN(fifteen) || math.IsInf(fifteen, 0) {
		return nil, HostLoadReasonMalformed
	}
	return &HostLoadAvg{One: one, Five: five, Fifteen: fifteen}, ""
}

func parseMacOSPressureLevel(level int32) (*HostMemoryPressureLevel, HostLoadWarningReason) {
	var out HostMemoryPressureLevel
	switch level {
	case 1:
		out = HostMemoryPressureNormal
	case 2:
		out = HostMemoryPressureWarn
	case 4:
		out = HostMemoryPressureCritical
	default:
		return nil, HostLoadReasonMalformed
	}
	return &out, ""
}

func finalizeHostLoadSnapshot(snap *HostLoadSnapshot, firstErrno int32) (*HostLoadSnapshot, error) {
	if snap.Warnings == nil {
		snap.Warnings = []HostLoadWarning{}
	}
	sort.Slice(snap.Warnings, func(i, j int) bool {
		if snap.Warnings[i].Field != snap.Warnings[j].Field {
			return snap.Warnings[i].Field < snap.Warnings[j].Field
		}
		return snap.Warnings[i].Reason < snap.Warnings[j].Reason
	})
	dedup := make([]HostLoadWarning, 0, len(snap.Warnings))
	for i, w := range snap.Warnings {
		if i == 0 || w != snap.Warnings[i-1] {
			dedup = append(dedup, w)
		}
	}
	snap.Warnings = dedup
	if !snap.HasAnyObservation() {
		return nil, syserror.System("no usable host load observations available", firstErrno)
	}
	return snap, nil
}

type rawTextResult struct {
	text string
	err  *rawHostSourceError
}

type rawBytesResult struct {
	data []byte
	err  *rawHostSourceError
}

type rawI32Result struct {
	val int32
	err *rawHostSourceError
}

type rawU32Result struct {
	val uint32
	err *rawHostSourceError
}

type rawU64Result struct {
	val uint64
	err *rawHostSourceError
}

type rawWindowsMemoryStatus struct {
	memoryLoad uint32
	totalPhys  uint64
	availPhys  uint64
}

type rawWinMemResult struct {
	val rawWindowsMemoryStatus
	err *rawHostSourceError
}

func assembleLinuxHostLoad(
	timestamp string,
	cpuOnline rawTextResult,
	loadavg rawTextResult,
	meminfo rawTextResult,
	psiCPU rawTextResult,
	psiMemory rawTextResult,
	psiIO rawTextResult,
	selfCgroupBefore rawTextResult,
	mountinfo rawTextResult,
	readCgroupFile func(string) rawTextResult,
	readSelfCgroupAfter func() rawTextResult,
) (*HostLoadSnapshot, error) {
	warnings := make([]HostLoadWarning, 0)
	var firstErrno int32
	noteErrno := func(e *rawHostSourceError) {
		if e != nil && firstErrno == 0 && e.errno != 0 {
			firstErrno = e.errno
		}
	}

	var logicalCPUs *uint32
	if cpuOnline.err != nil {
		noteErrno(cpuOnline.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: cpuOnline.err.warningReason()})
	} else if n, r := parseLinuxCPUOnlineList(cpuOnline.text); r != "" {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: r})
	} else {
		logicalCPUs = &n
	}

	var loadAvg *HostLoadAvg
	if loadavg.err != nil {
		noteErrno(loadavg.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULoadAvg, Reason: loadavg.err.warningReason()})
	} else if la, r := parseLinuxLoadAvg(loadavg.text); r != "" {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULoadAvg, Reason: r})
	} else {
		loadAvg = &la
	}

	var totalBytes, availBytes *uint64
	var availBasis *HostMemoryAvailableBasis
	if meminfo.err != nil {
		noteErrno(meminfo.err)
		reason := meminfo.err.warningReason()
		warnings = append(warnings,
			HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: reason},
			HostLoadWarning{Field: HostLoadFieldMemoryAvailableBytes, Reason: reason},
		)
	} else {
		tot, totW, avail, availW := parseLinuxMeminfo(meminfo.text)
		if totW != "" {
			warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: totW})
		}
		if availW != "" {
			warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryAvailableBytes, Reason: availW})
		}
		totalBytes = tot
		availBytes = avail
		if avail != nil {
			b := HostMemoryAvailableBasisLinuxMeminfo
			availBasis = &b
		}
	}

	var psiCPUVal *HostPSICPUResource
	if psiCPU.err != nil {
		noteErrno(psiCPU.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldPressurePSICPU, Reason: psiCPU.err.warningReason()})
	} else if some, _, r := parseLinuxPSIResource(psiCPU.text); r != "" {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldPressurePSICPU, Reason: r})
	} else {
		psiCPUVal = &HostPSICPUResource{Some: some}
	}

	evalFullPSI := func(res rawTextResult, field HostLoadWarningField) *HostPSIResource {
		if res.err != nil {
			noteErrno(res.err)
			warnings = append(warnings, HostLoadWarning{Field: field, Reason: res.err.warningReason()})
			return nil
		}
		some, full, r := parseLinuxPSIResource(res.text)
		if r != "" {
			warnings = append(warnings, HostLoadWarning{Field: field, Reason: r})
			return nil
		}
		return &HostPSIResource{Some: some, Full: full}
	}

	psiMemVal := evalFullPSI(psiMemory, HostLoadFieldPressurePSIMemory)
	psiIOVal := evalFullPSI(psiIO, HostLoadFieldPressurePSIIO)

	var psi *HostPSI
	if psiCPUVal != nil || psiMemVal != nil || psiIOVal != nil {
		psi = &HostPSI{CPU: psiCPUVal, Memory: psiMemVal, IO: psiIOVal}
	}

	var cgroup *HostCgroupV2
	if selfCgroupBefore.err != nil {
		noteErrno(selfCgroupBefore.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCgroup, Reason: selfCgroupBefore.err.warningReason()})
	} else {
		cgPath, v1Only, r := parseProcSelfCgroupV2(selfCgroupBefore.text)
		if r != "" {
			warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCgroup, Reason: r})
		} else if !v1Only {
			if mountinfo.err != nil {
				noteErrno(mountinfo.err)
				warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCgroup, Reason: mountinfo.err.warningReason()})
			} else if dir, rDir := resolveCgroupV2Dir(cgPath, mountinfo.text); rDir != "" {
				warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCgroup, Reason: rDir})
			} else {
				joinCg := func(name string) string {
					if dir == "/" {
						return "/" + name
					}
					return dir + "/" + name
				}
				var cgWarnings []HostLoadWarning

				var cpuMax *HostCgroupCPUMax
				if res := readCgroupFile(joinCg("cpu.max")); res.err != nil {
					noteErrno(res.err)
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupCPUMax, Reason: res.err.warningReason()})
				} else if v, rMax := parseCgroupCPUMax(res.text); rMax != "" {
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupCPUMax, Reason: rMax})
				} else {
					cpuMax = v
				}

				var memMax *HostCgroupLimit
				if res := readCgroupFile(joinCg("memory.max")); res.err != nil {
					noteErrno(res.err)
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupMemoryMaxBytes, Reason: res.err.warningReason()})
				} else if v, rMax := parseCgroupMemoryMax(res.text); rMax != "" {
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupMemoryMaxBytes, Reason: rMax})
				} else {
					memMax = v
				}

				var memCur *uint64
				if res := readCgroupFile(joinCg("memory.current")); res.err != nil {
					noteErrno(res.err)
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupMemoryCurrentBytes, Reason: res.err.warningReason()})
				} else if v, rCur := parseCgroupMemoryCurrent(res.text); rCur != "" {
					cgWarnings = append(cgWarnings, HostLoadWarning{Field: HostLoadFieldCgroupMemoryCurrentBytes, Reason: rCur})
				} else {
					memCur = v
				}

				afterRes := readSelfCgroupAfter()
				stillSame := false
				if afterRes.err != nil {
					noteErrno(afterRes.err)
				} else if afterPath, afterV1, afterR := parseProcSelfCgroupV2(afterRes.text); afterR == "" && !afterV1 && afterPath == cgPath {
					stillSame = true
				}

				if stillSame {
					warnings = append(warnings, cgWarnings...)
					cgroup = &HostCgroupV2{
						Version:            2,
						Scope:              "current_cgroup",
						CPUMax:             cpuMax,
						MemoryMaxBytes:     memMax,
						MemoryCurrentBytes: memCur,
					}
				} else {
					warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCgroup, Reason: HostLoadReasonScopeUnresolved})
				}
			}
		}
	}

	return finalizeHostLoadSnapshot(&HostLoadSnapshot{
		SchemaID:  HostLoadSnapshotSchemaID,
		Timestamp: timestamp,
		Platform:  "linux",
		CPU:       HostLoadCPU{LogicalCPUs: logicalCPUs, LoadAvg: loadAvg},
		Memory:    HostLoadMemory{TotalBytes: totalBytes, AvailableBytes: availBytes, AvailableBasis: availBasis},
		Pressure:  HostLoadPressure{PSI: psi},
		Cgroup:    cgroup,
		Warnings:  warnings,
	}, firstErrno)
}

func assembleMacOSHostLoad(
	timestamp string,
	hwLogicalCPU rawI32Result,
	vmLoadAvg rawBytesResult,
	hwMemsize rawU64Result,
	vmPressureLevel rawI32Result,
) (*HostLoadSnapshot, error) {
	warnings := make([]HostLoadWarning, 0)
	var firstErrno int32
	noteErrno := func(e *rawHostSourceError) {
		if e != nil && firstErrno == 0 && e.errno != 0 {
			firstErrno = e.errno
		}
	}

	var logicalCPUs *uint32
	if hwLogicalCPU.err != nil {
		noteErrno(hwLogicalCPU.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: hwLogicalCPU.err.warningReason()})
	} else if hwLogicalCPU.val <= 0 {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: HostLoadReasonOutOfRange})
	} else {
		v := uint32(hwLogicalCPU.val) // #nosec G115 -- checked > 0
		logicalCPUs = &v
	}

	var loadAvg *HostLoadAvg
	if vmLoadAvg.err != nil {
		noteErrno(vmLoadAvg.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULoadAvg, Reason: vmLoadAvg.err.warningReason()})
	} else if la, r := parseMacOSLoadAvgBytes(vmLoadAvg.data); r != "" {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULoadAvg, Reason: r})
	} else {
		loadAvg = la
	}

	var totalBytes *uint64
	if hwMemsize.err != nil {
		noteErrno(hwMemsize.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: hwMemsize.err.warningReason()})
	} else if hwMemsize.val == 0 {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: HostLoadReasonOutOfRange})
	} else {
		v := hwMemsize.val
		totalBytes = &v
	}

	var memLevel *HostMemoryPressureLevel
	if vmPressureLevel.err != nil {
		noteErrno(vmPressureLevel.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldPressureMemoryLevel, Reason: vmPressureLevel.err.warningReason()})
	} else if lvl, r := parseMacOSPressureLevel(vmPressureLevel.val); r != "" {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldPressureMemoryLevel, Reason: r})
	} else {
		memLevel = lvl
	}

	return finalizeHostLoadSnapshot(&HostLoadSnapshot{
		SchemaID:  HostLoadSnapshotSchemaID,
		Timestamp: timestamp,
		Platform:  "macos",
		CPU:       HostLoadCPU{LogicalCPUs: logicalCPUs, LoadAvg: loadAvg},
		Memory:    HostLoadMemory{TotalBytes: totalBytes},
		Pressure:  HostLoadPressure{MemoryLevel: memLevel},
		Warnings:  warnings,
	}, firstErrno)
}

func assembleWindowsHostLoad(
	timestamp string,
	activeProcessorCount rawU32Result,
	memStatus rawWinMemResult,
) (*HostLoadSnapshot, error) {
	warnings := make([]HostLoadWarning, 0)
	var firstErrno int32
	noteErrno := func(e *rawHostSourceError) {
		if e != nil && firstErrno == 0 && e.errno != 0 {
			firstErrno = e.errno
		}
	}

	var logicalCPUs *uint32
	if activeProcessorCount.err != nil {
		noteErrno(activeProcessorCount.err)
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: activeProcessorCount.err.warningReason()})
	} else if activeProcessorCount.val == 0 {
		warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldCPULogicalCPUs, Reason: HostLoadReasonOutOfRange})
	} else {
		v := activeProcessorCount.val
		logicalCPUs = &v
	}

	var totalBytes, availBytes *uint64
	var availBasis *HostMemoryAvailableBasis
	var memLoadPct *float64

	if memStatus.err != nil {
		noteErrno(memStatus.err)
		reason := memStatus.err.warningReason()
		warnings = append(warnings,
			HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: reason},
			HostLoadWarning{Field: HostLoadFieldMemoryAvailableBytes, Reason: reason},
			HostLoadWarning{Field: HostLoadFieldPressureMemoryLoadPct, Reason: reason},
		)
	} else {
		ms := memStatus.val
		if ms.totalPhys > 0 {
			t := ms.totalPhys
			totalBytes = &t
		} else {
			warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryTotalBytes, Reason: HostLoadReasonOutOfRange})
		}
		if totalBytes != nil {
			if ms.availPhys <= *totalBytes {
				a := ms.availPhys
				availBytes = &a
				b := HostMemoryAvailableBasisWindowsAvail
				availBasis = &b
			} else {
				warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldMemoryAvailableBytes, Reason: HostLoadReasonOutOfRange})
			}
		} else {
			a := ms.availPhys
			availBytes = &a
			b := HostMemoryAvailableBasisWindowsAvail
			availBasis = &b
		}
		if ms.memoryLoad <= 100 {
			pct := float64(ms.memoryLoad)
			memLoadPct = &pct
		} else {
			warnings = append(warnings, HostLoadWarning{Field: HostLoadFieldPressureMemoryLoadPct, Reason: HostLoadReasonOutOfRange})
		}
	}

	return finalizeHostLoadSnapshot(&HostLoadSnapshot{
		SchemaID:  HostLoadSnapshotSchemaID,
		Timestamp: timestamp,
		Platform:  "windows",
		CPU:       HostLoadCPU{LogicalCPUs: logicalCPUs},
		Memory:    HostLoadMemory{TotalBytes: totalBytes, AvailableBytes: availBytes, AvailableBasis: availBasis},
		Pressure:  HostLoadPressure{MemoryLoadPct: memLoadPct},
		Warnings:  warnings,
	}, firstErrno)
}
