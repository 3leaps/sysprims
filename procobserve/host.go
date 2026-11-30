// SPDX-License-Identifier: MIT OR Apache-2.0

package procobserve

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/3leaps/sysprims/evidence"
)

const (
	// HostCollectorName is the collector name embedded in host-identifier:v0 payloads.
	HostCollectorName = "sysprims"
	// HostCollectorVersion matches crates/sysprims-proc Cargo.toml version so
	// Rust and pure-Go collectors produce byte-identical canonical JSON.
	HostCollectorVersion = "0.5.1"
	// MaxIORegStdoutBytes caps /usr/sbin/ioreg stdout reads on macOS.
	MaxIORegStdoutBytes = 65536
)

const allZeroSHA256 = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// DefaultHostProducerRevision returns the deterministic, non-zero release-label
// sha256 producer revision shared across Rust and pure-Go host collectors
// (sha256("sysprims/host-identifier-collector/" + version)). Callers requiring
// exact-commit provenance should supply an explicit ProducerRevision.
func DefaultHostProducerRevision() string {
	sum := sha256.Sum256([]byte("sysprims/host-identifier-collector/" + HostCollectorVersion))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// HostCollectionOptions configures live host-identifier:v0 collection.
type HostCollectionOptions struct {
	Namespace           string
	HostSubjectKind     string
	ProbeDMIProductUUID bool
	ObservedAt          string
	ReportID            string
	ProducerRevision    string
	RootDir             string
}

// DefaultHostCollectionOptions returns safe unprivileged defaults.
func DefaultHostCollectionOptions() HostCollectionOptions {
	return HostCollectionOptions{
		Namespace:        "local/host",
		HostSubjectKind:  "os-installation",
		ReportID:         "host-identifier",
		ProducerRevision: DefaultHostProducerRevision(),
	}
}

// CollectedHostEvidence holds the observation-only report, host-identifier:v0
// payload, and derived identifiers. Raw source values are never retained.
type CollectedHostEvidence struct {
	Report    map[string]any
	Payload   map[string]any
	Composite *evidence.ObservedHostIdentifier
	Sources   map[evidence.HostSource]evidence.ObservedHostIdentifier
}

// CanonicalReportBytes emits RFC 8785 canonical JSON bytes for c.Report.
func (c CollectedHostEvidence) CanonicalReportBytes() ([]byte, error) {
	return evidence.MarshalCanonicalJSON(c.Report)
}

// CanonicalPayloadBytes emits RFC 8785 canonical JSON bytes for c.Payload.
func (c CollectedHostEvidence) CanonicalPayloadBytes() ([]byte, error) {
	return evidence.MarshalCanonicalJSON(c.Payload)
}

// CompositeUUIDv8 projects c.Composite.Value to RFC 9562 UUIDv8 if present.
func (c CollectedHostEvidence) CompositeUUIDv8() (string, bool, error) {
	if c.Composite == nil {
		return "", false, nil
	}
	u, err := c.Composite.ToUUIDv8()
	if err != nil {
		return "", false, err
	}
	return u, true, nil
}

type hostProbeOutcome struct {
	observed     bool
	rawCanonical string
	status       string
	reason       string
}

type hostBootIDOutcome struct {
	observed bool
	value    string
	status   string
	reason   string
}

type fileReadOutcome struct {
	kind  string // "ok", "not-present", "inaccessible", "symlink-or-non-regular", "oversize", "error"
	bytes []byte
	err   string
}

// CollectHostIdentifier collects live host-identifier:v0 evidence on the current OS.
func CollectHostIdentifier(opts HostCollectionOptions) (CollectedHostEvidence, error) {
	opts, observedAt, err := normalizeHostOptions(opts)
	if err != nil {
		return CollectedHostEvidence{}, err
	}
	if opts.RootDir != "" {
		return CollectLinuxHostFromRoot(opts.RootDir, opts, observedAt)
	}
	return collectPlatformHost(opts, observedAt)
}

// CollectLinuxHostFromRoot collects Linux host-identifier:v0 evidence from an
// explicit root directory (live "/" on Linux or fake-root test fixture).
func CollectLinuxHostFromRoot(root string, opts HostCollectionOptions, observedAt string) (CollectedHostEvidence, error) {
	opts, resolvedAt, err := normalizeHostOptions(opts)
	if err != nil {
		return CollectedHostEvidence{}, err
	}
	if observedAt != "" {
		if _, ok := evidence.ParseStrictUTCUnix(observedAt); !ok {
			return CollectedHostEvidence{}, errors.New("invalid observed_at timestamp")
		}
		resolvedAt = observedAt
	}

	machineIDProbe := probeLinuxMachineID(root)
	var dmiProbe hostProbeOutcome
	if opts.ProbeDMIProductUUID {
		dmiProbe = probeLinuxDMIProductUUID(root)
	} else {
		dmiProbe = hostProbeOutcome{
			status: "not-probed",
			reason: "elevated-source-not-requested",
		}
	}
	bootID := probeLinuxBootID(root)

	return assembleHostEvidence(
		opts,
		resolvedAt,
		"linux",
		"linux-host-observer",
		[]struct {
			src     evidence.HostSource
			outcome hostProbeOutcome
		}{
			{src: evidence.HostSourceMachineID, outcome: machineIDProbe},
			{src: evidence.HostSourceDMIProductUUID, outcome: dmiProbe},
		},
		bootID,
	)
}

// parseIORegIOPlatformUUID strictly extracts "IOPlatformUUID" = "<UUID>" from
// /usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice output.
func parseIORegIOPlatformUUID(stdout string) (string, error) {
	var found string
	haveFound := false
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(trimmed, `"IOPlatformUUID"`) {
			continue
		}
		lhs, rhs, ok := strings.Cut(trimmed, "=")
		if !ok {
			return "", errors.New("malformed")
		}
		if strings.TrimSpace(lhs) != `"IOPlatformUUID"` {
			continue
		}
		val := strings.TrimSpace(rhs)
		if len(val) < 2 || val[0] != '"' || val[len(val)-1] != '"' {
			return "", errors.New("malformed")
		}
		if haveFound {
			return "", errors.New("ambiguous-io-platform-uuid")
		}
		found = val[1 : len(val)-1]
		haveFound = true
	}
	if !haveFound {
		return "", errors.New("io-platform-uuid-not-found")
	}
	return found, nil
}

func probeLinuxMachineID(root string) hostProbeOutcome {
	res := readBoundedRegularFileStrictAncestors(root, []string{"etc"}, "machine-id", evidence.HostSourceMachineID.MaxBytes())
	if res.kind == "not-present" {
		fb := readBoundedRegularFileStrictAncestors(root, []string{"var", "lib", "dbus"}, "machine-id", evidence.HostSourceMachineID.MaxBytes())
		return outcomeToSourceProbe(fb, evidence.HostSourceMachineID)
	}
	return outcomeToSourceProbe(res, evidence.HostSourceMachineID)
}

func probeLinuxDMIProductUUID(root string) hostProbeOutcome {
	res := readBoundedRegularFileConfinedDir(root, filepath.Join("sys", "class", "dmi", "id"), "product_uuid", evidence.HostSourceDMIProductUUID.MaxBytes())
	return outcomeToSourceProbe(res, evidence.HostSourceDMIProductUUID)
}

func outcomeToSourceProbe(res fileReadOutcome, src evidence.HostSource) hostProbeOutcome {
	switch res.kind {
	case "ok":
		canonical, err := evidence.ValidateHostSourceValue(src, string(res.bytes), evidence.SourceFileRegular)
		if err != nil {
			code, ok := evidence.RefusalCode(err)
			if !ok {
				code = "malformed"
			}
			return hostProbeOutcome{status: "error", reason: code}
		}
		return hostProbeOutcome{observed: true, rawCanonical: canonical, status: "observed"}
	case "not-present":
		return hostProbeOutcome{status: "not-present", reason: "source-file-not-present"}
	case "inaccessible":
		return hostProbeOutcome{status: "inaccessible", reason: "source-file-inaccessible"}
	case "symlink-or-non-regular":
		return hostProbeOutcome{status: "error", reason: "symlink-or-non-regular"}
	case "oversize":
		return hostProbeOutcome{status: "error", reason: "oversize"}
	default:
		r := res.err
		if r == "" {
			r = "read-failed"
		}
		return hostProbeOutcome{status: "error", reason: r}
	}
}

func probeLinuxBootID(root string) hostBootIDOutcome {
	res := readBoundedRegularFileStrictAncestors(root, []string{"proc", "sys", "kernel", "random"}, "boot_id", 128)
	switch res.kind {
	case "ok":
		trimmed := strings.TrimSuffix(string(res.bytes), "\n")
		if isLowerUUIDString(trimmed) {
			return hostBootIDOutcome{observed: true, value: trimmed, status: "observed"}
		}
		return hostBootIDOutcome{status: "error", reason: "invalid-boot-id"}
	case "not-present":
		return hostBootIDOutcome{status: "not-present", reason: "boot-id-not-present"}
	case "inaccessible":
		return hostBootIDOutcome{status: "inaccessible", reason: "boot-id-inaccessible"}
	case "symlink-or-non-regular":
		return hostBootIDOutcome{status: "error", reason: "symlink-or-non-regular"}
	case "oversize":
		return hostBootIDOutcome{status: "error", reason: "oversize"}
	default:
		r := res.err
		if r == "" {
			r = "read-failed"
		}
		return hostBootIDOutcome{status: "error", reason: r}
	}
}

func assembleHostEvidence(
	opts HostCollectionOptions,
	observedAt string,
	platformFamily string,
	evidenceSourceLabel string,
	probes []struct {
		src     evidence.HostSource
		outcome hostProbeOutcome
	},
	bootID hostBootIDOutcome,
) (CollectedHostEvidence, error) {
	const hostSubjID = "host-local"
	reportIdentifiers := make([]any, 0, len(probes)+1)
	payloadSources := make([]any, 0, len(probes))
	derivedSources := make(map[evidence.HostSource]evidence.ObservedHostIdentifier)
	observedRaw := make(map[evidence.HostSource]string)
	probeStatusMap := make(map[evidence.HostSource]hostProbeOutcome)

	for _, p := range probes {
		probeStatusMap[p.src] = p.outcome
		if p.outcome.observed {
			ident, err := evidence.DeriveObservedHostSource(opts.Namespace, p.src, p.outcome.rawCanonical)
			if err != nil {
				return CollectedHostEvidence{}, err
			}
			identID := "id-src-" + string(p.src)
			reportIdentifiers = append(reportIdentifiers, map[string]any{
				"id":          identID,
				"subject_ref": hostSubjID,
				"namespace":   ident.Namespace,
				"value":       ident.Value,
				"derivation": map[string]any{
					"id":       ident.Derivation.ID,
					"revision": ident.Derivation.Revision,
				},
				"stability":      ident.Stability,
				"clone_behavior": ident.CloneBehavior,
			})
			payloadSources = append(payloadSources, map[string]any{
				"source":         string(p.src),
				"tier":           p.src.Tier(),
				"status":         "observed",
				"identifier_ref": identID,
			})
			derivedSources[p.src] = ident
			observedRaw[p.src] = p.outcome.rawCanonical
		} else {
			payloadSources = append(payloadSources, map[string]any{
				"source": string(p.src),
				"tier":   p.src.Tier(),
				"status": p.outcome.status,
				"reason": p.outcome.reason,
			})
		}
	}

	var compIdent *evidence.ObservedHostIdentifier
	var compJSON map[string]any
	var evIdentRef string

	if platformFamily == "linux" || platformFamily == "macos" {
		baseSrc := evidence.HostSourceMachineID
		if platformFamily == "macos" {
			baseSrc = evidence.HostSourceIOPlatformUUID
		}
		comp, err := evidence.DeriveHostComposite(opts.Namespace, platformFamily, observedRaw)
		if err == nil {
			compCopy := comp
			compIdent = &compCopy
			evIdentRef = "id-host-composite"
			reportIdentifiers = append(reportIdentifiers, map[string]any{
				"id":          evIdentRef,
				"subject_ref": hostSubjID,
				"namespace":   comp.Namespace,
				"value":       comp.Value,
				"derivation": map[string]any{
					"id":       comp.Derivation.ID,
					"revision": comp.Derivation.Revision,
				},
				"stability":      comp.Stability,
				"clone_behavior": comp.CloneBehavior,
			})
			compSrcs := make([]any, 0, len(comp.Sources))
			for _, s := range comp.Sources {
				compSrcs = append(compSrcs, string(s))
			}
			compJSON = map[string]any{
				"status":         "observed",
				"identifier_ref": evIdentRef,
				"sources":        compSrcs,
			}
		} else {
			blocking := probeStatusMap[baseSrc]
			status := blocking.status
			reason := blocking.reason
			if status == "" || status == "observed" {
				status = "error"
			}
			if reason == "" {
				reason = "base-tier-source-unavailable"
			}
			compJSON = map[string]any{
				"status":  status,
				"sources": []any{string(baseSrc)},
				"reason":  reason,
			}
		}
	} else {
		compJSON = map[string]any{
			"status":  "unsupported",
			"sources": []any{},
			"reason":  "windows-collector-not-qualified",
		}
	}

	var bootJSON map[string]any
	if bootID.observed {
		bootJSON = map[string]any{
			"status": "observed",
			"value":  bootID.value,
		}
	} else {
		bootJSON = map[string]any{
			"status": bootID.status,
			"reason": bootID.reason,
		}
	}

	payload := map[string]any{
		"profile": map[string]any{
			"id":       evidence.HostIdentifierProfileID,
			"revision": evidence.HostIdentifierProfileRevision,
		},
		"observed_at":       observedAt,
		"namespace":         opts.Namespace,
		"platform_family":   platformFamily,
		"host_subject_kind": opts.HostSubjectKind,
		"sources":           payloadSources,
		"composite":         compJSON,
		"continuity": map[string]any{
			"boot_id": bootJSON,
		},
		"collector": map[string]any{
			"name":    HostCollectorName,
			"version": HostCollectorVersion,
		},
	}

	if err := evidence.ValidateHostIdentifierPayload(payload); err != nil {
		return CollectedHostEvidence{}, fmt.Errorf("host payload validation failed: %w", err)
	}
	payloadDigest, err := evidence.CanonicalSHA256Value(payload)
	if err != nil {
		return CollectedHostEvidence{}, fmt.Errorf("canonical sha256 failed: %w", err)
	}

	evRec := map[string]any{
		"id":           "ev-host-identifier",
		"subject_ref":  hostSubjID,
		"method":       "os-observation",
		"source":       evidenceSourceLabel,
		"collector":    HostCollectorName,
		"collected_at": observedAt,
		"format_profile": map[string]any{
			"id":       evidence.HostIdentifierProfileID,
			"revision": evidence.HostIdentifierProfileRevision,
		},
		"digest": payloadDigest,
	}
	if evIdentRef != "" {
		evRec["identifier_ref"] = evIdentRef
	}

	report := evidence.BuildObservationOnlyReportEnvelope(
		opts.ReportID,
		observedAt,
		evidence.ReportProducer{
			Name:     HostCollectorName,
			Revision: opts.ProducerRevision,
		},
		[]any{map[string]any{
			"id":   hostSubjID,
			"kind": opts.HostSubjectKind,
		}},
		reportIdentifiers,
		[]any{evRec},
	)

	if err := evidence.ValidateIdentifierReportAdmission(report, payload, evidence.HostIdentifierProfileID); err != nil {
		return CollectedHostEvidence{}, fmt.Errorf("host report admission failed: %w", err)
	}

	return CollectedHostEvidence{
		Report:    report,
		Payload:   payload,
		Composite: compIdent,
		Sources:   derivedSources,
	}, nil
}

func normalizeHostOptions(opts HostCollectionOptions) (HostCollectionOptions, string, error) {
	if opts.Namespace == "" {
		opts.Namespace = "local/host"
	}
	if err := evidence.ValidateNamespace(opts.Namespace); err != nil {
		return opts, "", err
	}
	if opts.HostSubjectKind == "" {
		opts.HostSubjectKind = "os-installation"
	}
	switch opts.HostSubjectKind {
	case "physical-device", "os-installation", "virtual-machine", "container":
	default:
		return opts, "", fmt.Errorf("invalid host_subject_kind: %s", opts.HostSubjectKind)
	}
	if opts.ReportID == "" {
		opts.ReportID = "host-identifier"
	}
	if opts.ProducerRevision == "" {
		opts.ProducerRevision = DefaultHostProducerRevision()
	}
	if opts.ProducerRevision == allZeroSHA256 || !isValidSHA256Str(opts.ProducerRevision) {
		return opts, "", errors.New("invalid producer_revision")
	}
	observedAt := opts.ObservedAt
	if observedAt == "" {
		observedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	} else if _, ok := evidence.ParseStrictUTCUnix(observedAt); !ok {
		return opts, "", errors.New("invalid observed_at timestamp")
	}
	return opts, observedAt, nil
}

func isValidSHA256Str(s string) bool {
	hexPart, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := hexPart[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isLowerUUIDString(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
