// SPDX-License-Identifier: MIT OR Apache-2.0

package procobserve

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/3leaps/sysprims/evidence"
)

// ProcessCollectionOptions configures live process-identifier:v0 collection.
type ProcessCollectionOptions struct {
	Namespace        string
	HostNamespace    string
	ObservedAt       string
	ReportID         string
	ProducerRevision string
}

// DefaultProcessCollectionOptions returns default options for live process-identifier:v0 collection.
func DefaultProcessCollectionOptions() ProcessCollectionOptions {
	return ProcessCollectionOptions{
		Namespace:        "local/process",
		HostNamespace:    "local/host",
		ReportID:         "process-identifier",
		ProducerRevision: DefaultHostProducerRevision(),
	}
}

// CollectedProcessEvidence holds the derived process-incarnation:v0 identifier,
// bound host scope, admitted payload, and observation-only report envelope.
type CollectedProcessEvidence struct {
	Identifier evidence.ObservedProcessIdentifier
	HostScope  evidence.HostScopeDescriptor
	Payload    map[string]any
	Report     map[string]any
}

// CanonicalPayloadBytes returns RFC 8785 canonical JSON bytes of the process-identifier:v0 payload.
func (c *CollectedProcessEvidence) CanonicalPayloadBytes() ([]byte, error) {
	return evidence.MarshalCanonicalJSON(c.Payload)
}

// CanonicalReportBytes returns RFC 8785 canonical JSON bytes of the report envelope.
func (c *CollectedProcessEvidence) CanonicalReportBytes() ([]byte, error) {
	return evidence.MarshalCanonicalJSON(c.Report)
}

// UUIDv8 returns the one-way RFC 9562 UUIDv8 display projection of the process identifier.
func (c *CollectedProcessEvidence) UUIDv8() (string, error) {
	return evidence.ToUUIDv8(c.Identifier.Value)
}

// CollectProcessIdentifier chains live host-identifier collection with
// native-process-observation:v0 and strict process-identifier:v0 derivation.
func CollectProcessIdentifier(pid uint32, opts ProcessCollectionOptions) (CollectedProcessEvidence, error) {
	if pid == 0 || pid > math.MaxInt32 {
		return CollectedProcessEvidence{}, fmt.Errorf("invalid pid: must be in 1..=%d (got %d)", math.MaxInt32, pid)
	}
	if opts.Namespace == "" {
		opts.Namespace = "local/process"
	}
	if opts.HostNamespace == "" {
		opts.HostNamespace = "local/host"
	}
	if opts.ReportID == "" {
		opts.ReportID = "process-identifier"
	}
	if opts.ProducerRevision == "" {
		opts.ProducerRevision = DefaultHostProducerRevision()
	}

	if err := evidence.ValidateNamespace(opts.Namespace); err != nil {
		return CollectedProcessEvidence{}, fmt.Errorf("invalid namespace: %w", err)
	}
	if err := evidence.ValidateNamespace(opts.HostNamespace); err != nil {
		return CollectedProcessEvidence{}, fmt.Errorf("invalid host_namespace: %w", err)
	}

	observedAt := opts.ObservedAt
	if observedAt == "" {
		observedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	} else if _, ok := evidence.ParseStrictUTCUnix(observedAt); !ok {
		return CollectedProcessEvidence{}, errors.New("invalid observed_at timestamp (expected YYYY-MM-DDTHH:MM:SSZ)")
	}

	hostOpts := DefaultHostCollectionOptions()
	hostOpts.Namespace = opts.HostNamespace
	hostOpts.ProbeDMIProductUUID = false
	hostOpts.ObservedAt = observedAt
	hostOpts.ProducerRevision = opts.ProducerRevision

	hostCollected, err := CollectHostIdentifier(hostOpts)
	if err != nil {
		return CollectedProcessEvidence{}, err
	}
	if hostCollected.Composite == nil {
		return CollectedProcessEvidence{}, errors.New("host-scope-unavailable: live host composite identifier could not be established")
	}
	hostScope, err := hostCollected.Composite.ToHostScope()
	if err != nil {
		return CollectedProcessEvidence{}, err
	}

	obsHostScope := HostScope{
		IdentifierRef: "id-host-composite",
		Namespace:     hostScope.Namespace,
		Value:         hostScope.Value,
		Derivation:    hostScope.Derivation,
		Stability:     hostScope.Stability,
		CloneBehavior: hostScope.CloneBehavior,
	}
	obs, err := ObserveProcess(pid, obsHostScope, ObservationOptions{
		ObservedAt: observedAt,
		SubjectRef: "process-target",
	})
	if err != nil {
		return CollectedProcessEvidence{}, err
	}

	observer, ok := obs["observer"].(map[string]any)
	if !ok {
		return CollectedProcessEvidence{}, errors.New("observation missing observer")
	}
	procMap, ok := obs["process"].(map[string]any)
	if !ok {
		return CollectedProcessEvidence{}, errors.New("observation missing process")
	}

	strField := func(m map[string]any, k string) string {
		if m == nil {
			return ""
		}
		if v, ok := m[k].(string); ok {
			return v
		}
		return ""
	}
	mapField := func(m map[string]any, k string) map[string]any {
		if m == nil {
			return nil
		}
		if v, ok := m[k].(map[string]any); ok {
			return v
		}
		return nil
	}

	platformFamily := strField(observer, "platform_family")
	architecture := strField(observer, "architecture")
	timeNS := mapField(observer, "time_namespace")
	bootID := mapField(procMap, "boot_id")
	pidNS := mapField(procMap, "pid_numbering_namespace")
	startID := mapField(procMap, "start_identity")
	startProfMap := mapField(startID, "profile")
	startProf := evidence.ProfileRef{
		ID:       strField(startProfMap, "id"),
		Revision: strField(startProfMap, "revision"),
	}
	if platformFamily == "linux" &&
		startProf.ID == "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat:v0" {
		startProf.ID = "urn:3leaps:identity-evidence:start-identity:linux-procfs-stat-timens-scoped:v0"
	}

	pidStr := strconv.FormatUint(uint64(pid), 10)
	input := evidence.ProcessIdentifierInput{
		PlatformFamily:             platformFamily,
		Namespace:                  opts.Namespace,
		DerivationID:               evidence.ProcessIdentifierDerivationID,
		HostScope:                  hostScope,
		BootIDStatus:               strField(bootID, "status"),
		BootID:                     strField(bootID, "value"),
		PIDNumberingNamespaceState: strField(pidNS, "status"),
		PIDNumberingNamespace:      strField(pidNS, "value"),
		PID:                        pidStr,
		ObserverTimeNSStatus:       strField(timeNS, "status"),
		ObserverTimeNSValue:        strField(timeNS, "value"),
		StartIdentityStatus:        strField(startID, "status"),
		StartIdentityProfile:       startProf,
		RawStartTicks:              strField(startID, "value"),
	}

	identifier, err := evidence.DeriveProcessIdentifier(input)
	if err != nil {
		return CollectedProcessEvidence{}, err
	}

	projectFact := func(m map[string]any) map[string]any {
		status := strField(m, "status")
		if status == "" {
			status = "error"
		}
		if status == "observed" {
			return map[string]any{
				"status": "observed",
				"value":  strField(m, "value"),
			}
		}
		reason := strField(m, "reason")
		if reason == "" {
			reason = "unavailable"
		}
		return map[string]any{
			"status": status,
			"reason": reason,
		}
	}

	payload := map[string]any{
		"profile": map[string]any{
			"id":       evidence.ProcessIdentifierProfileID,
			"revision": evidence.ProcessIdentifierProfileRevision,
		},
		"observed_at":    observedAt,
		"namespace":      opts.Namespace,
		"identifier_ref": "id-proc-incarnation",
		"host_scope": map[string]any{
			"namespace": hostScope.Namespace,
			"value":     hostScope.Value,
			"derivation": map[string]any{
				"id":       hostScope.Derivation.ID,
				"revision": hostScope.Derivation.Revision,
			},
			"stability":      hostScope.Stability,
			"clone_behavior": hostScope.CloneBehavior,
		},
		"observer": map[string]any{
			"platform_family": platformFamily,
			"architecture":    architecture,
			"time_namespace":  projectFact(timeNS),
		},
		"process": map[string]any{
			"subject_ref":             "process-target",
			"boot_id":                 projectFact(bootID),
			"pid_numbering_namespace": projectFact(pidNS),
			"pid":                     pidStr,
			"start_identity": map[string]any{
				"status": "observed",
				"profile": map[string]any{
					"id":       startProf.ID,
					"revision": startProf.Revision,
				},
				"value": identifier.ProjectedStartIdentity,
			},
		},
		"collector": map[string]any{
			"name":    HostCollectorName,
			"version": HostCollectorVersion,
		},
	}

	if _, err := evidence.ValidateProcessIdentifierPayload(payload); err != nil {
		return CollectedProcessEvidence{}, fmt.Errorf("process payload validation failed: %w", err)
	}
	payloadDigest, err := evidence.CanonicalSHA256Value(payload)
	if err != nil {
		return CollectedProcessEvidence{}, fmt.Errorf("canonical sha256 failed: %w", err)
	}

	observerSource := "unsupported-process-observer"
	switch platformFamily {
	case "linux":
		observerSource = "linux-process-observer"
	case "macos":
		observerSource = "macos-process-observer"
	}

	reportIdentifier := map[string]any{
		"id":          "id-proc-incarnation",
		"subject_ref": "process-target",
		"namespace":   identifier.Namespace,
		"value":       identifier.Value,
		"derivation": map[string]any{
			"id":       identifier.Derivation.ID,
			"revision": identifier.Derivation.Revision,
		},
		"stability":      identifier.Stability,
		"clone_behavior": identifier.CloneBehavior,
	}

	evRec := map[string]any{
		"id":             "ev-process-identifier",
		"subject_ref":    "process-target",
		"identifier_ref": "id-proc-incarnation",
		"method":         "os-observation",
		"source":         observerSource,
		"collector":      HostCollectorName,
		"collected_at":   observedAt,
		"format_profile": map[string]any{
			"id":       evidence.ProcessIdentifierProfileID,
			"revision": evidence.ProcessIdentifierProfileRevision,
		},
		"digest": payloadDigest,
	}

	report := evidence.BuildObservationOnlyReportEnvelope(
		opts.ReportID,
		observedAt,
		evidence.ReportProducer{
			Name:     HostCollectorName,
			Revision: opts.ProducerRevision,
		},
		[]any{map[string]any{
			"id":   "process-target",
			"kind": "process",
		}},
		[]any{reportIdentifier},
		[]any{evRec},
	)

	if err := evidence.ValidateIdentifierReportAdmission(report, payload, evidence.ProcessIdentifierProfileID); err != nil {
		return CollectedProcessEvidence{}, fmt.Errorf("process report admission failed: %w", err)
	}

	return CollectedProcessEvidence{
		Identifier: identifier,
		HostScope:  hostScope,
		Payload:    payload,
		Report:     report,
	}, nil
}
