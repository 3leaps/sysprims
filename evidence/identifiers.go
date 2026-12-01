// SPDX-License-Identifier: MIT OR Apache-2.0

package evidence

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	HostIdentifierProfileID       = "urn:3leaps:identity-evidence:host-identifier:v0"
	HostIdentifierProfileRevision = "sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076"
	HostIdentifierSchemaRevision  = "sha256:cd12001ccc66afd538110e2247042282666f9050a02c60d4015a6fd3277880ba"

	HostDeclarationProfileID       = "urn:3leaps:identity-evidence:host-declaration:v0"
	HostDeclarationProfileRevision = "sha256:260aabe29bf5bb7cd7a51d7bcb99b42c04dfe0a7bd4cb9d3983645545a7dcba0"
	HostDeclarationDerivationID    = "urn:3leaps:identity-evidence:host-declaration-token:v0"

	ProcessIdentifierProfileID       = "urn:3leaps:identity-evidence:process-identifier:v0"
	ProcessIdentifierProfileRevision = "sha256:b59ff0da2d9cb416ece8249845512140e68055f9ad0fc49eff45957f1d144a5f"
	ProcessIdentifierDerivationID    = "urn:3leaps:identity-evidence:process-incarnation:v0"

	ProcessDeclarationProfileID       = "urn:3leaps:identity-evidence:process-declaration:v0"
	ProcessDeclarationProfileRevision = "sha256:a1fc2f0ac8f4135ab3314f5e76c5478c7d996ac38803febfe264d72e7742745a"
	ProcessDeclarationDerivationID    = "urn:3leaps:identity-evidence:process-declaration-token:v0"

	HostCompositeDerivationID = "urn:3leaps:identity-evidence:host-composite:v0"

	MacOSKinfoStartTimeProfileID = "urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0"
	WindowsFiletimeProfileID     = "urn:3leaps:identity-evidence:start-identity:windows-filetime:v0"
	StartIdentityProfileRevision = "sha256:8a4347fcec0ad51874f28c6c1dfc6ca0888e9ccf2e25f239ba46b9be9d3749cb"

	MaxNamespaceScalars      = 512
	MaxDeclarationLabels     = 32
	MaxDeclaredStringScalars = 256
)

var (
	domainHostSource         = []byte("3leaps.identity-evidence.host-identifier.source.v0\x00")
	domainHostComposite      = []byte("3leaps.identity-evidence.host-identifier.composite.v0\x00")
	domainHostDeclaration    = []byte("3leaps.identity-evidence.host-declaration.v0\x00")
	domainProcessIdentifier  = []byte("3leaps.identity-evidence.process-identifier.v0\x00")
	domainProcessDeclaration = []byte("3leaps.identity-evidence.process-declaration.v0\x00")

	knownPlaceholders = map[string]struct{}{
		"not settable":                         {},
		"not specified":                        {},
		"to be filled by o.e.m.":               {},
		"default string":                       {},
		"system uuid":                          {},
		"03000200-0400-0500-0006-000700080009": {},
	}
)

// HostSource names one closed host-identifier:v0 source.
type HostSource string

const (
	HostSourceMachineID      HostSource = "machine-id"
	HostSourceDMIProductUUID HostSource = "dmi-product-uuid"
	HostSourceIOPlatformUUID HostSource = "io-platform-uuid"
	HostSourceContainerID    HostSource = "container-id"
	HostSourceSMBIOSUUID     HostSource = "smbios-uuid"
	HostSourceMachineGUID    HostSource = "machine-guid"
)

// ParseHostSource parses a closed host-identifier:v0 source slug.
func ParseHostSource(s string) (HostSource, bool) {
	switch HostSource(s) {
	case HostSourceMachineID, HostSourceDMIProductUUID, HostSourceIOPlatformUUID,
		HostSourceContainerID, HostSourceSMBIOSUUID, HostSourceMachineGUID:
		return HostSource(s), true
	default:
		return "", false
	}
}

// DerivationID returns the normative derivation URN for s.
func (s HostSource) DerivationID() string {
	switch s {
	case HostSourceMachineID:
		return "urn:3leaps:identity-evidence:host-source:machine-id:v0"
	case HostSourceDMIProductUUID:
		return "urn:3leaps:identity-evidence:host-source:dmi-product-uuid:v0"
	case HostSourceIOPlatformUUID:
		return "urn:3leaps:identity-evidence:host-source:io-platform-uuid:v0"
	case HostSourceContainerID:
		return "urn:3leaps:identity-evidence:host-source:container-id:v0"
	case HostSourceSMBIOSUUID:
		return "urn:3leaps:identity-evidence:host-source:smbios-uuid:v0"
	case HostSourceMachineGUID:
		return "urn:3leaps:identity-evidence:host-source:machine-guid:v0"
	default:
		return ""
	}
}

// Tier returns the source tier ("base", "elevated", "weak", or "reserved").
func (s HostSource) Tier() string {
	switch s {
	case HostSourceMachineID, HostSourceIOPlatformUUID:
		return "base"
	case HostSourceDMIProductUUID:
		return "elevated"
	case HostSourceContainerID:
		return "weak"
	default:
		return "reserved"
	}
}

// Stability returns the normative stability classification for s.
func (s HostSource) Stability() string {
	switch s {
	case HostSourceMachineID, HostSourceMachineGUID:
		return "installation"
	case HostSourceDMIProductUUID, HostSourceIOPlatformUUID, HostSourceSMBIOSUUID:
		return "device"
	case HostSourceContainerID:
		return "process"
	default:
		return "unknown"
	}
}

// CloneBehavior returns the normative clone_behavior classification for s.
func (s HostSource) CloneBehavior() string {
	switch s {
	case HostSourceMachineID, HostSourceMachineGUID:
		return "copyable"
	default:
		return "unknown"
	}
}

// MaxBytes returns the maximum raw input byte length for s.
func (s HostSource) MaxBytes() int {
	switch s {
	case HostSourceMachineID:
		return 33
	case HostSourceContainerID:
		return 128
	default:
		return 64
	}
}

// SourceFileKind describes the OS file kind checked before reading bytes.
type SourceFileKind string

const (
	SourceFileRegular         SourceFileKind = "regular"
	SourceFileSymlink         SourceFileKind = "symlink"
	SourceFileDirectory       SourceFileKind = "directory"
	SourceFileOtherNonRegular SourceFileKind = "other-non-regular"
)

// Typed refusal code slugs (1:1 with crucible v0.2.15 profiles).
const (
	RefusalEmpty                            = "empty"
	RefusalOversize                         = "oversize"
	RefusalSymlinkOrNonRegular              = "symlink-or-non-regular"
	RefusalMalformed                        = "malformed"
	RefusalAllZero                          = "all-zero"
	RefusalAllOnes                          = "all-ones"
	RefusalUninitialized                    = "uninitialized"
	RefusalKnownPlaceholder                 = "known-placeholder"
	RefusalInvalidNamespace                 = "invalid-namespace"
	RefusalInvalidDerivationID              = "invalid-derivation-id"
	RefusalInvalidSHA256Value               = "invalid-sha256-value"
	RefusalBaseTierSourceUnavailable        = "base-tier-source-unavailable"
	RefusalUnsupportedPlatform              = "unsupported-platform"
	RefusalInvalidDeclaredProperty          = "invalid-declared-property"
	RefusalTooManyLabels                    = "too-many-labels"
	RefusalUnestablishedHostScope           = "unestablished-host-scope"
	RefusalWindowsCollectorNotQualified     = "windows-collector-not-qualified"
	RefusalMissingBootID                    = "missing-boot-id"
	RefusalMissingStartIdentity             = "missing-start-identity"
	RefusalMissingPIDNamespace              = "missing-pid-namespace"
	RefusalIncompatibleStartIdentityProfile = "incompatible-start-identity-profile"
	RefusalUnprojectedTimeNamespace         = "unprojected-time-namespace"
	RefusalClockDomainMismatch              = "clock-domain-mismatch"
	RefusalInvalidMacOSNamespaceState       = "invalid-macos-namespace-state"
	RefusalInvalidStartIdentity             = "invalid-start-identity"
	RefusalInvalidPID                       = "invalid-pid"
	RefusalMethodMismatch                   = "method-mismatch"
	RefusalObservationOnlyViolation         = "observation-only-violation"
	RefusalInvalidPayload                   = "invalid-payload"
	RefusalDigestMismatch                   = "digest-mismatch"
	RefusalIdentifierBindingMismatch        = "identifier-binding-mismatch"
	RefusalCanonicalizationFailed           = "canonicalization-failed"
)

// HostScopeDescriptor is the host_scope shape shared by native-process-observation
// and process-identifier:v0.
type HostScopeDescriptor struct {
	Namespace     string     `json:"namespace"`
	Value         string     `json:"value"`
	Derivation    ProfileRef `json:"derivation"`
	Stability     string     `json:"stability"`
	CloneBehavior string     `json:"clone_behavior"`
}

// ObservedHostIdentifier is a host identifier derived from os-observation.
// Only ObservedHostIdentifier with established stability can convert to
// HostScopeDescriptor; DeclaredHostIdentifier has no conversion method.
type ObservedHostIdentifier struct {
	Namespace     string       `json:"namespace"`
	Value         string       `json:"value"`
	Derivation    ProfileRef   `json:"derivation"`
	Stability     string       `json:"stability"`
	CloneBehavior string       `json:"clone_behavior"`
	Sources       []HostSource `json:"sources"`
}

// ToHostScope converts o into a HostScopeDescriptor iff its stability is
// established (boot, installation, enrollment, or device).
func (o ObservedHostIdentifier) ToHostScope() (HostScopeDescriptor, error) {
	if !IsEstablishedStability(o.Stability) {
		return HostScopeDescriptor{}, newRefusal(RefusalUnestablishedHostScope)
	}
	return HostScopeDescriptor{
		Namespace:     o.Namespace,
		Value:         o.Value,
		Derivation:    o.Derivation,
		Stability:     o.Stability,
		CloneBehavior: o.CloneBehavior,
	}, nil
}

// ToUUIDv8 projects o.Value to a deterministic RFC 9562 UUIDv8 display string.
func (o ObservedHostIdentifier) ToUUIDv8() (string, error) {
	return ToUUIDv8(o.Value)
}

// MarshalCanonicalJSON serializes o to RFC 8785 canonical JSON bytes.
func (o ObservedHostIdentifier) MarshalCanonicalJSON() ([]byte, error) {
	return MarshalCanonicalJSON(o)
}

// DeclaredHostIdentifier is an off-host bare-claim host identifier
// (host-declaration:v0). Intentionally exposes no ToHostScope conversion.
type DeclaredHostIdentifier struct {
	Namespace     string     `json:"namespace"`
	Value         string     `json:"value"`
	Derivation    ProfileRef `json:"derivation"`
	Stability     string     `json:"stability"`
	CloneBehavior string     `json:"clone_behavior"`
}

// ToUUIDv8 projects d.Value to a deterministic RFC 9562 UUIDv8 display string.
func (d DeclaredHostIdentifier) ToUUIDv8() (string, error) {
	return ToUUIDv8(d.Value)
}

// MarshalCanonicalJSON serializes d to RFC 8785 canonical JSON bytes.
func (d DeclaredHostIdentifier) MarshalCanonicalJSON() ([]byte, error) {
	return MarshalCanonicalJSON(d)
}

// ObservedProcessIdentifier is an observed process incarnation identifier
// (process-identifier:v0).
type ObservedProcessIdentifier struct {
	Namespace              string     `json:"namespace"`
	Value                  string     `json:"value"`
	Derivation             ProfileRef `json:"derivation"`
	Stability              string     `json:"stability"`
	CloneBehavior          string     `json:"clone_behavior"`
	ProjectedStartIdentity string     `json:"projected_start_identity"`
}

// ToUUIDv8 projects p.Value to a deterministic RFC 9562 UUIDv8 display string.
func (p ObservedProcessIdentifier) ToUUIDv8() (string, error) {
	return ToUUIDv8(p.Value)
}

// MarshalCanonicalJSON serializes p to RFC 8785 canonical JSON bytes.
func (p ObservedProcessIdentifier) MarshalCanonicalJSON() ([]byte, error) {
	return MarshalCanonicalJSON(p)
}

// DeclaredProcessIdentifier is an off-host bare-claim process identifier
// (process-declaration:v0).
type DeclaredProcessIdentifier struct {
	Namespace     string     `json:"namespace"`
	Value         string     `json:"value"`
	Derivation    ProfileRef `json:"derivation"`
	Stability     string     `json:"stability"`
	CloneBehavior string     `json:"clone_behavior"`
}

// ToUUIDv8 projects d.Value to a deterministic RFC 9562 UUIDv8 display string.
func (d DeclaredProcessIdentifier) ToUUIDv8() (string, error) {
	return ToUUIDv8(d.Value)
}

// MarshalCanonicalJSON serializes d to RFC 8785 canonical JSON bytes.
func (d DeclaredProcessIdentifier) MarshalCanonicalJSON() ([]byte, error) {
	return MarshalCanonicalJSON(d)
}

// HostDeclarationProperties holds closed declared_properties for host-declaration:v0.
// Optional fields use pointers so explicit empty values (including labels:{})
// remain distinct from absence during RFC 8785 JCS canonicalization and validation.
type HostDeclarationProperties struct {
	Platform         string             `json:"platform"`
	HostName         string             `json:"host_name"`
	AccountOrProject *string            `json:"account_or_project,omitempty"`
	Region           *string            `json:"region,omitempty"`
	Labels           *map[string]string `json:"labels,omitempty"`
}

// UnmarshalJSON enforces the closed host-declaration declared_properties schema,
// rejecting duplicate keys (including inside labels), invalid UTF-8, lone UTF-16
// surrogates, unknown keys, missing required fields, and explicit null members.
func (p *HostDeclarationProperties) UnmarshalJSON(data []byte) error {
	if _, err := AdmitReportBytes(data); err != nil {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	raw, err := decodeStrictJSONObject(data)
	if err != nil {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	var out HostDeclarationProperties
	var hasPlatform, hasHostName bool
	for k, v := range raw {
		if isJSONNull(v) {
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
		switch k {
		case "platform":
			if err := json.Unmarshal(v, &out.Platform); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			hasPlatform = true
		case "host_name":
			if err := json.Unmarshal(v, &out.HostName); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			hasHostName = true
		case "account_or_project":
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.AccountOrProject = &s
		case "region":
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.Region = &s
		case "labels":
			m, err := decodeStrictStringMap(v)
			if err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.Labels = &m
		default:
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
	}
	if !hasPlatform || !hasHostName {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	*p = out
	return nil
}

// ParseHostDeclarationProperties strictly decodes and validates closed
// host-declaration:v0 declared_properties JSON bytes.
func ParseHostDeclarationProperties(data []byte) (HostDeclarationProperties, error) {
	var props HostDeclarationProperties
	if err := json.Unmarshal(data, &props); err != nil {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidDeclaredProperty)
	}
	if err := validateHostDeclarationProperties(props); err != nil {
		return HostDeclarationProperties{}, err
	}
	return props, nil
}

// ProcessDeclarationProperties holds closed declared_properties for process-declaration:v0.
// Optional fields use pointers so explicit empty values (including labels:{})
// remain distinct from absence during RFC 8785 JCS canonicalization and validation.
type ProcessDeclarationProperties struct {
	WorkloadName      string             `json:"workload_name"`
	IncarnationRef    string             `json:"incarnation_ref"`
	HostIdentifierRef *string            `json:"host_identifier_ref,omitempty"`
	StartedAt         *string            `json:"started_at,omitempty"`
	Labels            *map[string]string `json:"labels,omitempty"`
}

// UnmarshalJSON enforces the closed process-declaration declared_properties schema,
// rejecting duplicate keys (including inside labels), invalid UTF-8, lone UTF-16
// surrogates, unknown keys, missing required fields, and explicit null members.
func (p *ProcessDeclarationProperties) UnmarshalJSON(data []byte) error {
	if _, err := AdmitReportBytes(data); err != nil {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	raw, err := decodeStrictJSONObject(data)
	if err != nil {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	var out ProcessDeclarationProperties
	var hasWorkload, hasIncarnation bool
	for k, v := range raw {
		if isJSONNull(v) {
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
		switch k {
		case "workload_name":
			if err := json.Unmarshal(v, &out.WorkloadName); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			hasWorkload = true
		case "incarnation_ref":
			if err := json.Unmarshal(v, &out.IncarnationRef); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			hasIncarnation = true
		case "host_identifier_ref":
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.HostIdentifierRef = &s
		case "started_at":
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.StartedAt = &s
		case "labels":
			m, err := decodeStrictStringMap(v)
			if err != nil {
				return newRefusal(RefusalInvalidDeclaredProperty)
			}
			out.Labels = &m
		default:
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
	}
	if !hasWorkload || !hasIncarnation {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	*p = out
	return nil
}

// ParseProcessDeclarationProperties strictly decodes and validates closed
// process-declaration:v0 declared_properties JSON bytes.
func ParseProcessDeclarationProperties(data []byte) (ProcessDeclarationProperties, error) {
	var props ProcessDeclarationProperties
	if err := json.Unmarshal(data, &props); err != nil {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidDeclaredProperty)
	}
	if err := validateProcessDeclarationProperties(props); err != nil {
		return ProcessDeclarationProperties{}, err
	}
	return props, nil
}

// ProcessIdentifierInput carries inputs for process-identifier:v0 admission and derivation.
type ProcessIdentifierInput struct {
	PlatformFamily             string
	Namespace                  string
	DerivationID               string
	HostScope                  HostScopeDescriptor
	BootIDStatus               string
	BootID                     string
	PIDNumberingNamespaceState string
	PIDNumberingNamespace      string
	PID                        string
	ObserverTimeNSStatus       string
	ObserverTimeNSValue        string
	StartIdentityStatus        string
	StartIdentityProfile       ProfileRef
	RawStartTicks              string
}

// HostCompareOutcome is the top-level verdict class for CompareHostIdentifiers.
type HostCompareOutcome string

const (
	HostCompareMatch        HostCompareOutcome = "match"
	HostCompareMismatch     HostCompareOutcome = "mismatch"
	HostCompareInsufficient HostCompareOutcome = "insufficient"
)

// HostCompareCode is the exact verdict/refusal code for CompareHostIdentifiers.
type HostCompareCode string

const (
	HostCodeMatch                      HostCompareCode = "host-match"
	HostCodeMatchRebooted              HostCompareCode = "host-match-rebooted"
	HostCodeIdentifierMismatch         HostCompareCode = "host-identifier-mismatch"
	HostCodeMissingPolicy              HostCompareCode = "missing-policy"
	HostCodeDeclarationNotComparable   HostCompareCode = "declaration-not-comparable"
	HostCodeMethodNotComparable        HostCompareCode = "method-not-comparable"
	HostCodeNamespaceMismatch          HostCompareCode = "namespace-mismatch"
	HostCodeCompositeBasisDiffers      HostCompareCode = "composite-basis-differs"
	HostCodeDerivationRevisionMismatch HostCompareCode = "derivation-revision-mismatch"
	HostCodeSourceUnavailable          HostCompareCode = "source-unavailable"
	HostCodeUnestablishedStability     HostCompareCode = "unestablished-stability"
	HostCodeDisallowedCloneBehavior    HostCompareCode = "disallowed-clone-behavior"
)

// HostComparePolicy holds explicit comparison policy (no implicit defaults).
type HostComparePolicy struct {
	AllowedCloneBehaviors       []string `json:"allowed_clone_behaviors"`
	HasAllowedCloneBehaviors    bool     `json:"-"`
	RequireEstablishedStability *bool    `json:"require_established_stability"`
}

// HostCompareSide represents one side of a host identifier comparison.
type HostCompareSide struct {
	Method             string   `json:"method"`
	FormatProfile      string   `json:"format_profile,omitempty"`
	Namespace          string   `json:"namespace"`
	DerivationID       string   `json:"derivation_id"`
	DerivationRevision string   `json:"derivation_revision"`
	Value              *string  `json:"value"`
	Sources            []string `json:"sources"`
	Stability          string   `json:"stability"`
	CloneBehavior      string   `json:"clone_behavior"`
	BootID             *string  `json:"boot_id"`
	Status             string   `json:"status"`
}

// HostCompareVerdict is the deterministic result of CompareHostIdentifiers.
type HostCompareVerdict struct {
	Outcome HostCompareOutcome `json:"outcome"`
	Code    HostCompareCode    `json:"code"`
}

// QualifiedSlug returns "<outcome>:<code>".
func (v HostCompareVerdict) QualifiedSlug() string {
	return string(v.Outcome) + ":" + string(v.Code)
}

// ReportProducer holds producer metadata for observation-only report envelopes
// (report.schema.json: {name, revision} only).
type ReportProducer struct {
	Name     string `json:"name"`
	Revision string `json:"revision"`
}

// ValidateNamespace enforces non-empty UTF-8, <= 512 Unicode scalar values, and no NUL.
func ValidateNamespace(ns string) error {
	if ns == "" || !utf8.ValidString(ns) || strings.ContainsRune(ns, 0) || utf8.RuneCountInString(ns) > MaxNamespaceScalars {
		return newRefusal(RefusalInvalidNamespace)
	}
	return nil
}

// IsEstablishedStability reports whether stability is one of boot, installation,
// enrollment, or device.
func IsEstablishedStability(stability string) bool {
	switch stability {
	case "boot", "installation", "enrollment", "device":
		return true
	default:
		return false
	}
}

// ValidateHostSourceValue validates and normalizes one raw host source input
// against host-identifier:v0 grammar and deny-list rules without echoing raw
// input in errors.
func ValidateHostSourceValue(source HostSource, raw string, fileKind SourceFileKind) (string, error) {
	if fileKind != SourceFileRegular {
		return "", newRefusal(RefusalSymlinkOrNonRegular)
	}
	if len(raw) > source.MaxBytes() {
		return "", newRefusal(RefusalOversize)
	}
	stripped := strings.TrimSuffix(raw, "\n")
	if stripped == "" || isAllWhitespace(stripped) {
		return "", newRefusal(RefusalEmpty)
	}
	if strings.ContainsRune(stripped, 0) {
		return "", newRefusal(RefusalMalformed)
	}
	if strings.EqualFold(stripped, "uninitialized") {
		return "", newRefusal(RefusalUninitialized)
	}
	trimmedLower := asciiToLower(strings.TrimSpace(stripped))
	if _, ok := knownPlaceholders[trimmedLower]; ok {
		return "", newRefusal(RefusalKnownPlaceholder)
	}

	candidate := stripped
	if source == HostSourceIOPlatformUUID {
		candidate = asciiToLower(stripped)
	}

	var validGrammar bool
	switch source {
	case HostSourceMachineID:
		validGrammar = isLowerHex(candidate, 32)
	case HostSourceContainerID:
		validGrammar = isLowerHex(candidate, 64)
	case HostSourceDMIProductUUID, HostSourceIOPlatformUUID, HostSourceSMBIOSUUID, HostSourceMachineGUID:
		validGrammar = isCanonicalLowerUUID(candidate)
	default:
		validGrammar = false
	}
	if !validGrammar {
		return "", newRefusal(RefusalMalformed)
	}
	if isAllHexChar(candidate, '0') {
		return "", newRefusal(RefusalAllZero)
	}
	if isAllHexChar(candidate, 'f') {
		return "", newRefusal(RefusalAllOnes)
	}
	return candidate, nil
}

// DeriveHostSourceToken derives sha256:<64 lowercase hex> for one host source.
func DeriveHostSourceToken(namespace, derivationID, sourceName, canonicalValue string) (string, error) {
	if err := ValidateNamespace(namespace); err != nil {
		return "", err
	}
	if derivationID == "" || strings.ContainsRune(derivationID, 0) {
		return "", newRefusal(RefusalInvalidDerivationID)
	}
	var buf bytes.Buffer
	buf.Write(domainHostSource)
	writeLP(&buf, namespace)
	writeLP(&buf, derivationID)
	writeLP(&buf, sourceName)
	writeLP(&buf, canonicalValue)
	return sha256Prefixed(buf.Bytes()), nil
}

// DeriveObservedHostSource derives an ObservedHostIdentifier for one validated source.
func DeriveObservedHostSource(namespace string, source HostSource, canonicalValue string) (ObservedHostIdentifier, error) {
	val, err := DeriveHostSourceToken(namespace, source.DerivationID(), string(source), canonicalValue)
	if err != nil {
		return ObservedHostIdentifier{}, err
	}
	return ObservedHostIdentifier{
		Namespace:     namespace,
		Value:         val,
		Derivation:    ProfileRef{ID: source.DerivationID(), Revision: HostIdentifierProfileRevision},
		Stability:     source.Stability(),
		CloneBehavior: source.CloneBehavior(),
		Sources:       []HostSource{source},
	}, nil
}

// DeriveHostComposite derives the fixed unprivileged base-tier host composite
// (host-composite:v0). Never degrades; ignores elevated/weak sources.
func DeriveHostComposite(namespace, platformFamily string, observedSources map[HostSource]string) (ObservedHostIdentifier, error) {
	if err := ValidateNamespace(namespace); err != nil {
		return ObservedHostIdentifier{}, err
	}
	var required []HostSource
	switch platformFamily {
	case "linux":
		required = []HostSource{HostSourceMachineID}
	case "macos":
		required = []HostSource{HostSourceIOPlatformUUID}
	case "windows":
		return ObservedHostIdentifier{}, newRefusal(RefusalWindowsCollectorNotQualified)
	default:
		return ObservedHostIdentifier{}, newRefusal(RefusalUnsupportedPlatform)
	}

	type pair struct {
		src HostSource
		val string
	}
	pairs := make([]pair, 0, len(required))
	for _, src := range required {
		raw, ok := observedSources[src]
		if !ok {
			return ObservedHostIdentifier{}, newRefusal(RefusalBaseTierSourceUnavailable)
		}
		canonical, err := ValidateHostSourceValue(src, raw, SourceFileRegular)
		if err != nil {
			return ObservedHostIdentifier{}, newRefusal(RefusalBaseTierSourceUnavailable)
		}
		pairs = append(pairs, pair{src: src, val: canonical})
	}
	sort.Slice(pairs, func(i, j int) bool { return string(pairs[i].src) < string(pairs[j].src) })

	var buf bytes.Buffer
	buf.Write(domainHostComposite)
	writeLP(&buf, namespace)
	writeLP(&buf, HostCompositeDerivationID)
	writeLP(&buf, platformFamily)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], checkedUint32Len(len(pairs)))
	buf.Write(cnt[:])

	stability := "device"
	cloneBehavior := "device-bound"
	sources := make([]HostSource, 0, len(pairs))
	for i, p := range pairs {
		writeLP(&buf, string(p.src))
		writeLP(&buf, p.val)
		sources = append(sources, p.src)
		if i == 0 || stabilityRank(p.src.Stability()) < stabilityRank(stability) {
			stability = p.src.Stability()
		}
		if i == 0 || cloneBehaviorRank(p.src.CloneBehavior()) > cloneBehaviorRank(cloneBehavior) {
			cloneBehavior = p.src.CloneBehavior()
		}
	}

	return ObservedHostIdentifier{
		Namespace:     namespace,
		Value:         sha256Prefixed(buf.Bytes()),
		Derivation:    ProfileRef{ID: HostCompositeDerivationID, Revision: HostIdentifierProfileRevision},
		Stability:     stability,
		CloneBehavior: cloneBehavior,
		Sources:       sources,
	}, nil
}

// ToUUIDv8 projects a validated "sha256:<64 lowercase hex>" identifier value
// into a deterministic one-way RFC 9562 UUIDv8 display string (8-4-4-4-12).
func ToUUIDv8(sha256Value string) (string, error) {
	if !isSHA256Digest(sha256Value) {
		return "", newRefusal(RefusalInvalidSHA256Value)
	}
	hexPart := sha256Value[len("sha256:"):]
	var b [16]byte
	for i := 0; i < 16; i++ {
		hi, ok1 := hexNibble(hexPart[2*i])
		lo, ok2 := hexNibble(hexPart[2*i+1])
		if !ok1 || !ok2 {
			return "", newRefusal(RefusalInvalidSHA256Value)
		}
		b[i] = (hi << 4) | lo
	}
	b[6] = (b[6] & 0x0f) | 0x80
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf(
		"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[0], b[1], b[2], b[3],
		b[4], b[5],
		b[6], b[7],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15],
	), nil
}

func validateHostDeclarationProperties(props HostDeclarationProperties) error {
	if err := validateDeclaredString(props.Platform); err != nil {
		return err
	}
	if err := validateDeclaredString(props.HostName); err != nil {
		return err
	}
	if props.AccountOrProject != nil {
		if err := validateDeclaredString(*props.AccountOrProject); err != nil {
			return err
		}
	}
	if props.Region != nil {
		if err := validateDeclaredString(*props.Region); err != nil {
			return err
		}
	}
	if props.Labels != nil {
		if *props.Labels == nil {
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
		if err := validateDeclaredLabels(*props.Labels); err != nil {
			return err
		}
	}
	return nil
}

func validateProcessDeclarationProperties(props ProcessDeclarationProperties) error {
	if err := validateDeclaredString(props.WorkloadName); err != nil {
		return err
	}
	if err := validateDeclaredString(props.IncarnationRef); err != nil {
		return err
	}
	if props.HostIdentifierRef != nil {
		if err := validateDeclaredString(*props.HostIdentifierRef); err != nil {
			return err
		}
	}
	if props.StartedAt != nil {
		if err := validateDeclaredString(*props.StartedAt); err != nil {
			return err
		}
		if _, ok := ParseStrictUTCUnix(*props.StartedAt); !ok {
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
	}
	if props.Labels != nil {
		if *props.Labels == nil {
			return newRefusal(RefusalInvalidDeclaredProperty)
		}
		if err := validateDeclaredLabels(*props.Labels); err != nil {
			return err
		}
	}
	return nil
}

// DeriveHostDeclaration derives a DeclaredHostIdentifier (host-declaration:v0)
// and returns the identifier plus its RFC 8785 JCS declared_properties bytes.
func DeriveHostDeclaration(namespace string, props HostDeclarationProperties) (DeclaredHostIdentifier, []byte, error) {
	if err := ValidateNamespace(namespace); err != nil {
		return DeclaredHostIdentifier{}, nil, err
	}
	if err := validateHostDeclarationProperties(props); err != nil {
		return DeclaredHostIdentifier{}, nil, err
	}

	jcsBytes, err := MarshalCanonicalJSON(props)
	if err != nil {
		return DeclaredHostIdentifier{}, nil, newRefusal(RefusalCanonicalizationFailed)
	}
	var buf bytes.Buffer
	buf.Write(domainHostDeclaration)
	writeLP(&buf, namespace)
	writeLP(&buf, HostDeclarationDerivationID)
	writeLPBytes(&buf, jcsBytes)

	return DeclaredHostIdentifier{
		Namespace:     namespace,
		Value:         sha256Prefixed(buf.Bytes()),
		Derivation:    ProfileRef{ID: HostDeclarationDerivationID, Revision: HostDeclarationProfileRevision},
		Stability:     "unknown",
		CloneBehavior: "copyable",
	}, jcsBytes, nil
}

// DeriveProcessDeclaration derives a DeclaredProcessIdentifier
// (process-declaration:v0) and returns the identifier plus its RFC 8785 JCS
// declared_properties bytes.
func DeriveProcessDeclaration(namespace string, props ProcessDeclarationProperties) (DeclaredProcessIdentifier, []byte, error) {
	if err := ValidateNamespace(namespace); err != nil {
		return DeclaredProcessIdentifier{}, nil, err
	}
	if err := validateProcessDeclarationProperties(props); err != nil {
		return DeclaredProcessIdentifier{}, nil, err
	}

	jcsBytes, err := MarshalCanonicalJSON(props)
	if err != nil {
		return DeclaredProcessIdentifier{}, nil, newRefusal(RefusalCanonicalizationFailed)
	}
	var buf bytes.Buffer
	buf.Write(domainProcessDeclaration)
	writeLP(&buf, namespace)
	writeLP(&buf, ProcessDeclarationDerivationID)
	writeLPBytes(&buf, jcsBytes)

	return DeclaredProcessIdentifier{
		Namespace:     namespace,
		Value:         sha256Prefixed(buf.Bytes()),
		Derivation:    ProfileRef{ID: ProcessDeclarationDerivationID, Revision: ProcessDeclarationProfileRevision},
		Stability:     "unknown",
		CloneBehavior: "copyable",
	}, jcsBytes, nil
}

// DeriveProcessIdentifier validates semantic admission rules and derives an
// ObservedProcessIdentifier (process-identifier:v0) with clock-domain-scoped
// start_identity projection and revision-independent HostScope framing.
func DeriveProcessIdentifier(input ProcessIdentifierInput) (ObservedProcessIdentifier, error) {
	if err := ValidateNamespace(input.Namespace); err != nil {
		return ObservedProcessIdentifier{}, err
	}
	if input.DerivationID != ProcessIdentifierDerivationID {
		return ObservedProcessIdentifier{}, newRefusal(RefusalInvalidDerivationID)
	}
	switch input.PlatformFamily {
	case "windows":
		return ObservedProcessIdentifier{}, newRefusal(RefusalWindowsCollectorNotQualified)
	case "linux", "macos":
	default:
		return ObservedProcessIdentifier{}, newRefusal(RefusalUnsupportedPlatform)
	}
	if !isValidProcessHostScope(input.PlatformFamily, input.HostScope) {
		return ObservedProcessIdentifier{}, newRefusal(RefusalUnestablishedHostScope)
	}
	if input.BootIDStatus != "observed" || !isCanonicalLowerUUID(input.BootID) {
		return ObservedProcessIdentifier{}, newRefusal(RefusalMissingBootID)
	}
	if input.StartIdentityStatus != "observed" || input.RawStartTicks == "" {
		return ObservedProcessIdentifier{}, newRefusal(RefusalMissingStartIdentity)
	}
	pidNum, err := strconv.ParseInt(input.PID, 10, 64)
	if err != nil || pidNum <= 0 || pidNum > math.MaxInt32 || strconv.FormatInt(pidNum, 10) != input.PID {
		return ObservedProcessIdentifier{}, newRefusal(RefusalInvalidPID)
	}

	var pidNSFramed, projectedStart string
	switch input.PlatformFamily {
	case "linux":
		if input.PIDNumberingNamespaceState != "observed" || !isValidNSToken(input.PIDNumberingNamespace, "pidns") {
			return ObservedProcessIdentifier{}, newRefusal(RefusalMissingPIDNamespace)
		}
		if input.StartIdentityProfile.ID != LinuxProcfsStatTimensScopedProfileID ||
			input.StartIdentityProfile.Revision != StartIdentityProfileRevision {
			return ObservedProcessIdentifier{}, newRefusal(RefusalIncompatibleStartIdentityProfile)
		}
		var clockDomain string
		switch input.ObserverTimeNSStatus {
		case "observed":
			if !isValidNSToken(input.ObserverTimeNSValue, "timens") {
				return ObservedProcessIdentifier{}, newRefusal(RefusalUnprojectedTimeNamespace)
			}
			clockDomain = input.ObserverTimeNSValue
		case "not-present":
			clockDomain = "host-boottime"
		default:
			return ObservedProcessIdentifier{}, newRefusal(RefusalUnprojectedTimeNamespace)
		}
		if dom, rest, hasSep := strings.Cut(input.RawStartTicks, ";ticks="); hasSep {
			if dom != clockDomain || !isValidU64Decimal(rest) {
				return ObservedProcessIdentifier{}, newRefusal(RefusalClockDomainMismatch)
			}
			projectedStart = input.RawStartTicks
		} else if isValidU64Decimal(input.RawStartTicks) {
			projectedStart = clockDomain + ";ticks=" + input.RawStartTicks
		} else {
			return ObservedProcessIdentifier{}, newRefusal(RefusalClockDomainMismatch)
		}
		pidNSFramed = input.PIDNumberingNamespace
	case "macos":
		if input.PIDNumberingNamespaceState != "unsupported" || input.ObserverTimeNSStatus != "unsupported" {
			return ObservedProcessIdentifier{}, newRefusal(RefusalInvalidMacOSNamespaceState)
		}
		if input.StartIdentityProfile.ID != MacOSKinfoStartTimeProfileID ||
			input.StartIdentityProfile.Revision != StartIdentityProfileRevision {
			return ObservedProcessIdentifier{}, newRefusal(RefusalIncompatibleStartIdentityProfile)
		}
		if !isValidMacOSStartTime(input.RawStartTicks) {
			return ObservedProcessIdentifier{}, newRefusal(RefusalInvalidStartIdentity)
		}
		pidNSFramed = ""
		projectedStart = input.RawStartTicks
	}

	var buf bytes.Buffer
	buf.Write(domainProcessIdentifier)
	writeLP(&buf, input.Namespace)
	writeLP(&buf, input.DerivationID)
	writeLP(&buf, input.HostScope.Namespace)
	writeLP(&buf, input.HostScope.Value)
	writeLP(&buf, input.HostScope.Derivation.ID)
	writeLP(&buf, input.HostScope.Stability)
	writeLP(&buf, input.HostScope.CloneBehavior)
	writeLP(&buf, input.BootID)
	writeLP(&buf, pidNSFramed)
	writeLP(&buf, input.PID)
	writeLP(&buf, input.StartIdentityProfile.ID)
	writeLP(&buf, projectedStart)

	return ObservedProcessIdentifier{
		Namespace:              input.Namespace,
		Value:                  sha256Prefixed(buf.Bytes()),
		Derivation:             ProfileRef{ID: input.DerivationID, Revision: ProcessIdentifierProfileRevision},
		Stability:              "process",
		CloneBehavior:          "unknown",
		ProjectedStartIdentity: projectedStart,
	}, nil
}

// CompareHostIdentifiers compares two host observations under an explicit
// policy with no implicit defaults (host-identifier:v0).
func CompareHostIdentifiers(baseline, candidate HostCompareSide, policy HostComparePolicy) HostCompareVerdict {
	if (!policy.HasAllowedCloneBehaviors && policy.AllowedCloneBehaviors == nil) || policy.RequireEstablishedStability == nil {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeMissingPolicy}
	}
	if isDeclarationSide(baseline) || isDeclarationSide(candidate) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeDeclarationNotComparable}
	}
	if !isObservedHostSide(baseline) || !isObservedHostSide(candidate) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeMethodNotComparable}
	}
	if baseline.Namespace != candidate.Namespace {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeNamespaceMismatch}
	}
	if baseline.DerivationID != candidate.DerivationID || !equalSortedStrings(baseline.Sources, candidate.Sources) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeCompositeBasisDiffers}
	}
	if baseline.DerivationRevision != candidate.DerivationRevision {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeDerivationRevisionMismatch}
	}
	if baseline.Status != "observed" || candidate.Status != "observed" || baseline.Value == nil || candidate.Value == nil {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeSourceUnavailable}
	}
	if *policy.RequireEstablishedStability && (!IsEstablishedStability(baseline.Stability) || !IsEstablishedStability(candidate.Stability)) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeUnestablishedStability}
	}
	if !containsString(policy.AllowedCloneBehaviors, baseline.CloneBehavior) || !containsString(policy.AllowedCloneBehaviors, candidate.CloneBehavior) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeDisallowedCloneBehavior}
	}
	if !isSHA256Digest(*baseline.Value) || !isSHA256Digest(*candidate.Value) {
		return HostCompareVerdict{Outcome: HostCompareInsufficient, Code: HostCodeSourceUnavailable}
	}
	if *baseline.Value != *candidate.Value {
		return HostCompareVerdict{Outcome: HostCompareMismatch, Code: HostCodeIdentifierMismatch}
	}
	if baseline.BootID != nil && candidate.BootID != nil && *baseline.BootID != "" && *candidate.BootID != "" && *baseline.BootID != *candidate.BootID {
		return HostCompareVerdict{Outcome: HostCompareMatch, Code: HostCodeMatchRebooted}
	}
	return HostCompareVerdict{Outcome: HostCompareMatch, Code: HostCodeMatch}
}

var (
	identFactStatuses = map[string]struct{}{
		"observed": {}, "not-present": {}, "inaccessible": {},
		"unsupported": {}, "not-probed": {}, "error": {}, "unknown": {},
	}
	identHostSubjectKinds = map[string]struct{}{
		"physical-device": {}, "os-installation": {}, "virtual-machine": {}, "container": {},
	}
	identSourceTiers = map[string]struct{}{
		"base": {}, "elevated": {}, "weak": {}, "reserved": {},
	}
	identStabilities = map[string]struct{}{
		"unknown": {}, "process": {}, "boot": {}, "installation": {}, "enrollment": {}, "device": {},
	}
	identCloneBehaviors = map[string]struct{}{
		"unknown": {}, "copyable": {}, "regenerated": {}, "device-bound": {},
	}
)

func checkClosedMapKeys(obj map[string]any, required, optional []string) bool {
	allowed := make(map[string]struct{}, len(required)+len(optional))
	for _, k := range required {
		if _, ok := obj[k]; !ok {
			return false
		}
		allowed[k] = struct{}{}
	}
	for _, k := range optional {
		allowed[k] = struct{}{}
	}
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			return false
		}
	}
	return true
}

func checkProfilePinMap(v any, expectedID, expectedRev string) bool {
	obj, ok := v.(map[string]any)
	if !ok || len(obj) != 2 {
		return false
	}
	id, ok1 := obj["id"].(string)
	rev, ok2 := obj["revision"].(string)
	return ok1 && ok2 && id == expectedID && rev == expectedRev
}

func checkCollectorObjMap(v any, requireOperatorRole bool) bool {
	obj, ok := v.(map[string]any)
	if !ok {
		return false
	}
	req := []string{"name", "version"}
	if requireOperatorRole {
		req = []string{"name", "version", "role"}
	}
	if !checkClosedMapKeys(obj, req, nil) {
		return false
	}
	name, ok1 := obj["name"].(string)
	ver, ok2 := obj["version"].(string)
	if !ok1 || !ok2 {
		return false
	}
	if n := utf8.RuneCountInString(name); n < 1 || n > 128 {
		return false
	}
	if n := utf8.RuneCountInString(ver); n < 1 || n > 128 {
		return false
	}
	if requireOperatorRole {
		role, ok := obj["role"].(string)
		if !ok || role != "operator-side" {
			return false
		}
	}
	return true
}

func checkBootIDFactMap(v any) bool {
	obj, ok := v.(map[string]any)
	if !ok || !checkClosedMapKeys(obj, []string{"status"}, []string{"value", "reason"}) {
		return false
	}
	status, ok := obj["status"].(string)
	if !ok {
		return false
	}
	if _, ok := identFactStatuses[status]; !ok {
		return false
	}
	if status == "observed" {
		if _, hasReason := obj["reason"]; hasReason {
			return false
		}
		val, ok := obj["value"].(string)
		return ok && isCanonicalLowerUUID(val)
	}
	if _, hasVal := obj["value"]; hasVal {
		return false
	}
	reason, ok := obj["reason"].(string)
	return ok && isNonEmpty512(reason)
}

func checkNamespaceFactMap(v any) bool {
	obj, ok := v.(map[string]any)
	if !ok || !checkClosedMapKeys(obj, []string{"status"}, []string{"value", "reason"}) {
		return false
	}
	status, ok := obj["status"].(string)
	if !ok {
		return false
	}
	if _, ok := identFactStatuses[status]; !ok {
		return false
	}
	if status == "observed" {
		if _, hasReason := obj["reason"]; hasReason {
			return false
		}
		val, ok := obj["value"].(string)
		if !ok {
			return false
		}
		scheme, rest, found := strings.Cut(val, ":")
		if !found || len(scheme) < 2 || len(scheme) > 32 || scheme[0] < 'a' || scheme[0] > 'z' {
			return false
		}
		for i := 1; i < len(scheme); i++ {
			if !isLowerAlnumOrHyphen(scheme[i]) {
				return false
			}
		}
		if len(rest) < 1 || len(rest) > 256 {
			return false
		}
		for i := 0; i < len(rest); i++ {
			if rest[i] < 0x21 || rest[i] > 0x7e {
				return false
			}
		}
		return true
	}
	if _, hasVal := obj["value"]; hasVal {
		return false
	}
	reason, ok := obj["reason"].(string)
	return ok && isNonEmpty512(reason)
}

func isLowerAlnumOrHyphen(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func isLowerAlnumOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

func isValidArchSlug(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerAlnumOrUnderscore(s[i]) {
			return false
		}
	}
	return true
}

// ValidateHostIdentifierPayload validates a host-identifier:v0 evidence payload
// against its closed schema and pinned revision.
func ValidateHostIdentifierPayload(payload map[string]any) error {
	if payload == nil || !checkClosedMapKeys(payload, []string{
		"profile", "observed_at", "namespace", "platform_family",
		"host_subject_kind", "sources", "composite", "continuity", "collector",
	}, nil) {
		return newRefusal(RefusalInvalidPayload)
	}
	if !checkProfilePinMap(payload["profile"], HostIdentifierProfileID, HostIdentifierProfileRevision) {
		return newRefusal(RefusalMethodMismatch)
	}
	obsAt, ok := payload["observed_at"].(string)
	if !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	if _, ok := ParseStrictUTCUnix(obsAt); !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	ns, ok := payload["namespace"].(string)
	if !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	if err := ValidateNamespace(ns); err != nil {
		return err
	}
	pf, ok := payload["platform_family"].(string)
	if !ok || (pf != "linux" && pf != "macos" && pf != "windows") {
		return newRefusal(RefusalInvalidPayload)
	}
	hsk, ok := payload["host_subject_kind"].(string)
	if !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	if _, ok := identHostSubjectKinds[hsk]; !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	sources, ok := payload["sources"].([]any)
	if !ok || len(sources) == 0 || len(sources) > 16 {
		return newRefusal(RefusalInvalidPayload)
	}
	seenSources := make(map[HostSource]struct{}, len(sources))
	observedSources := make(map[HostSource]struct{}, len(sources))
	sourceStatuses := make(map[HostSource]string, len(sources))
	for _, item := range sources {
		sp, ok := item.(map[string]any)
		if !ok || !checkClosedMapKeys(sp, []string{"source", "tier", "status"}, []string{"identifier_ref", "reason"}) {
			return newRefusal(RefusalInvalidPayload)
		}
		srcStr, ok1 := sp["source"].(string)
		tierStr, ok2 := sp["tier"].(string)
		statusStr, ok3 := sp["status"].(string)
		if !ok1 || !ok2 || !ok3 {
			return newRefusal(RefusalInvalidPayload)
		}
		src, ok := ParseHostSource(srcStr)
		if !ok {
			return newRefusal(RefusalInvalidPayload)
		}
		if _, dup := seenSources[src]; dup || !sourceAllowedOnPlatform(pf, src) {
			return newRefusal(RefusalInvalidPayload)
		}
		seenSources[src] = struct{}{}
		if _, ok := identSourceTiers[tierStr]; !ok || tierStr != src.Tier() {
			return newRefusal(RefusalInvalidPayload)
		}
		if _, ok := identFactStatuses[statusStr]; !ok {
			return newRefusal(RefusalInvalidPayload)
		}
		if pf == "windows" {
			if statusStr != "unsupported" {
				return newRefusal(RefusalInvalidPayload)
			}
			if _, hasRef := sp["identifier_ref"]; hasRef {
				return newRefusal(RefusalInvalidPayload)
			}
			if reason, _ := sp["reason"].(string); reason != "windows-collector-not-qualified" {
				return newRefusal(RefusalInvalidPayload)
			}
		} else if statusStr == "observed" {
			if _, hasReason := sp["reason"]; hasReason {
				return newRefusal(RefusalInvalidPayload)
			}
			iref, ok := sp["identifier_ref"].(string)
			if !ok || !isLocalID(iref) {
				return newRefusal(RefusalInvalidPayload)
			}
			observedSources[src] = struct{}{}
		} else {
			if _, hasRef := sp["identifier_ref"]; hasRef {
				return newRefusal(RefusalInvalidPayload)
			}
			reason, ok := sp["reason"].(string)
			if !ok || !isNonEmpty512(reason) {
				return newRefusal(RefusalInvalidPayload)
			}
		}
		sourceStatuses[src] = statusStr
	}
	comp, ok := payload["composite"].(map[string]any)
	if !ok || !checkClosedMapKeys(comp, []string{"status", "sources"}, []string{"identifier_ref", "reason"}) {
		return newRefusal(RefusalInvalidPayload)
	}
	compStatus, ok1 := comp["status"].(string)
	compSourcesRaw, ok2 := comp["sources"].([]any)
	if !ok1 || !ok2 || len(compSourcesRaw) > 8 {
		return newRefusal(RefusalInvalidPayload)
	}
	if _, ok := identFactStatuses[compStatus]; !ok {
		return newRefusal(RefusalInvalidPayload)
	}
	compSources := make([]HostSource, 0, len(compSourcesRaw))
	for _, cs := range compSourcesRaw {
		s, ok := cs.(string)
		if !ok {
			return newRefusal(RefusalInvalidPayload)
		}
		src, ok := ParseHostSource(s)
		if !ok {
			return newRefusal(RefusalInvalidPayload)
		}
		compSources = append(compSources, src)
	}
	var expectedBasis []HostSource
	switch pf {
	case "linux":
		expectedBasis = []HostSource{HostSourceMachineID}
	case "macos":
		expectedBasis = []HostSource{HostSourceIOPlatformUUID}
	}
	if pf == "windows" {
		if compStatus != "unsupported" || len(compSources) != 0 {
			return newRefusal(RefusalInvalidPayload)
		}
		if _, hasRef := comp["identifier_ref"]; hasRef {
			return newRefusal(RefusalInvalidPayload)
		}
		if reason, _ := comp["reason"].(string); reason != "windows-collector-not-qualified" {
			return newRefusal(RefusalInvalidPayload)
		}
	} else if compStatus == "observed" {
		if len(compSources) != len(expectedBasis) {
			return newRefusal(RefusalInvalidPayload)
		}
		for i, src := range expectedBasis {
			if compSources[i] != src {
				return newRefusal(RefusalInvalidPayload)
			}
			if _, obs := observedSources[src]; !obs {
				return newRefusal(RefusalInvalidPayload)
			}
		}
		if _, hasReason := comp["reason"]; hasReason {
			return newRefusal(RefusalInvalidPayload)
		}
		iref, ok := comp["identifier_ref"].(string)
		if !ok || !isLocalID(iref) {
			return newRefusal(RefusalInvalidPayload)
		}
	} else {
		if len(compSources) != len(expectedBasis) {
			return newRefusal(RefusalInvalidPayload)
		}
		for i, src := range expectedBasis {
			if compSources[i] != src {
				return newRefusal(RefusalInvalidPayload)
			}
		}
		if len(expectedBasis) > 0 && sourceStatuses[expectedBasis[0]] != compStatus {
			return newRefusal(RefusalInvalidPayload)
		}
		if _, hasRef := comp["identifier_ref"]; hasRef {
			return newRefusal(RefusalInvalidPayload)
		}
		reason, ok := comp["reason"].(string)
		if !ok || !isNonEmpty512(reason) {
			return newRefusal(RefusalInvalidPayload)
		}
	}
	cont, ok := payload["continuity"].(map[string]any)
	if !ok || !checkClosedMapKeys(cont, []string{"boot_id"}, nil) || !checkBootIDFactMap(cont["boot_id"]) {
		return newRefusal(RefusalInvalidPayload)
	}
	if !checkCollectorObjMap(payload["collector"], false) {
		return newRefusal(RefusalInvalidPayload)
	}
	return nil
}

// ValidateHostDeclarationPayload validates a host-declaration:v0 evidence payload.
func ValidateHostDeclarationPayload(payload map[string]any) (HostDeclarationProperties, error) {
	if payload == nil || !checkClosedMapKeys(payload, []string{
		"profile", "declared_at", "namespace", "identifier_ref",
		"derivation", "declared_properties", "collector", "subject_note",
	}, nil) {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if !checkProfilePinMap(payload["profile"], HostDeclarationProfileID, HostDeclarationProfileRevision) {
		return HostDeclarationProperties{}, newRefusal(RefusalMethodMismatch)
	}
	if !checkProfilePinMap(payload["derivation"], HostDeclarationDerivationID, HostDeclarationProfileRevision) {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	declAt, ok := payload["declared_at"].(string)
	if !ok {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := ParseStrictUTCUnix(declAt); !ok {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	ns, ok := payload["namespace"].(string)
	if !ok {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if err := ValidateNamespace(ns); err != nil {
		return HostDeclarationProperties{}, err
	}
	iref, ok := payload["identifier_ref"].(string)
	if !ok || !isLocalID(iref) {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if !checkCollectorObjMap(payload["collector"], true) {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	note, ok := payload["subject_note"].(string)
	if !ok || !isNonEmpty512(note) {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	rawProps, err := json.Marshal(payload["declared_properties"])
	if err != nil {
		return HostDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	return ParseHostDeclarationProperties(rawProps)
}

// ValidateProcessDeclarationPayload validates a process-declaration:v0 evidence payload.
func ValidateProcessDeclarationPayload(payload map[string]any) (ProcessDeclarationProperties, error) {
	if payload == nil || !checkClosedMapKeys(payload, []string{
		"profile", "declared_at", "namespace", "identifier_ref",
		"derivation", "declared_properties", "collector", "subject_note",
	}, nil) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if !checkProfilePinMap(payload["profile"], ProcessDeclarationProfileID, ProcessDeclarationProfileRevision) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalMethodMismatch)
	}
	if !checkProfilePinMap(payload["derivation"], ProcessDeclarationDerivationID, ProcessDeclarationProfileRevision) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	declAt, ok := payload["declared_at"].(string)
	if !ok {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := ParseStrictUTCUnix(declAt); !ok {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	ns, ok := payload["namespace"].(string)
	if !ok {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if err := ValidateNamespace(ns); err != nil {
		return ProcessDeclarationProperties{}, err
	}
	iref, ok := payload["identifier_ref"].(string)
	if !ok || !isLocalID(iref) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	if !checkCollectorObjMap(payload["collector"], true) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	note, ok := payload["subject_note"].(string)
	if !ok || !isNonEmpty512(note) {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	rawProps, err := json.Marshal(payload["declared_properties"])
	if err != nil {
		return ProcessDeclarationProperties{}, newRefusal(RefusalInvalidPayload)
	}
	return ParseProcessDeclarationProperties(rawProps)
}

// ValidateProcessIdentifierPayload validates a process-identifier:v0 evidence
// payload against its closed schema, pinned revision, and incarnation semantics.
func ValidateProcessIdentifierPayload(payload map[string]any) (*ObservedProcessIdentifier, error) {
	if payload == nil || !checkClosedMapKeys(payload, []string{
		"profile", "observed_at", "namespace", "host_scope", "observer", "process", "collector",
	}, []string{"identifier_ref"}) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if !checkProfilePinMap(payload["profile"], ProcessIdentifierProfileID, ProcessIdentifierProfileRevision) {
		return nil, newRefusal(RefusalMethodMismatch)
	}
	obsAt, ok := payload["observed_at"].(string)
	if !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := ParseStrictUTCUnix(obsAt); !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	ns, ok := payload["namespace"].(string)
	if !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if err := ValidateNamespace(ns); err != nil {
		return nil, err
	}
	hasIdentRef := false
	if rawIR, exists := payload["identifier_ref"]; exists {
		ir, ok := rawIR.(string)
		if !ok || !isLocalID(ir) {
			return nil, newRefusal(RefusalInvalidPayload)
		}
		hasIdentRef = true
	}

	hs, ok := payload["host_scope"].(map[string]any)
	if !ok || !checkClosedMapKeys(hs, []string{"namespace", "value", "derivation", "stability", "clone_behavior"}, []string{"identifier_ref"}) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if rawIR, exists := hs["identifier_ref"]; exists {
		ir, ok := rawIR.(string)
		if !ok || !isLocalID(ir) {
			return nil, newRefusal(RefusalInvalidPayload)
		}
	}
	hsNS, ok1 := hs["namespace"].(string)
	hsVal, ok2 := hs["value"].(string)
	hsDeriv, ok3 := hs["derivation"].(map[string]any)
	hsStab, ok4 := hs["stability"].(string)
	hsClone, ok5 := hs["clone_behavior"].(string)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !isNonEmpty512(hsNS) || !isNonEmpty512(hsVal) || len(hsDeriv) != 2 {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	hsDerivID, dOk1 := hsDeriv["id"].(string)
	hsDerivRev, dOk2 := hsDeriv["revision"].(string)
	if !dOk1 || !dOk2 || !isNonEmpty512(hsDerivID) || !isSHA256Digest(hsDerivRev) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := identStabilities[hsStab]; !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := identCloneBehaviors[hsClone]; !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}

	obs, ok := payload["observer"].(map[string]any)
	if !ok || !checkClosedMapKeys(obs, []string{"platform_family", "architecture", "time_namespace"}, nil) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	platform, ok1 := obs["platform_family"].(string)
	arch, ok2 := obs["architecture"].(string)
	if !ok1 || !ok2 || (platform != "linux" && platform != "macos" && platform != "windows") || !isValidArchSlug(arch) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if !checkNamespaceFactMap(obs["time_namespace"]) {
		return nil, newRefusal(RefusalInvalidPayload)
	}

	procObj, ok := payload["process"].(map[string]any)
	if !ok || !checkClosedMapKeys(procObj, []string{
		"subject_ref", "boot_id", "pid_numbering_namespace", "pid", "start_identity",
	}, nil) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	subjRef, ok := procObj["subject_ref"].(string)
	if !ok || !isLocalID(subjRef) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if !checkBootIDFactMap(procObj["boot_id"]) || !checkNamespaceFactMap(procObj["pid_numbering_namespace"]) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	pidStr, ok := procObj["pid"].(string)
	if !ok || !isValidPIDString(pidStr) {
		return nil, newRefusal(RefusalInvalidPID)
	}

	si, ok := procObj["start_identity"].(map[string]any)
	if !ok || !checkClosedMapKeys(si, []string{"status", "profile"}, []string{"value", "reason"}) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	siStatus, ok1 := si["status"].(string)
	siProf, ok2 := si["profile"].(map[string]any)
	if !ok1 || !ok2 || len(siProf) != 2 {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if _, ok := identFactStatuses[siStatus]; !ok {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	siProfID, pOk1 := siProf["id"].(string)
	siProfRev, pOk2 := siProf["revision"].(string)
	if !pOk1 || !pOk2 || !isNonEmpty512(siProfID) || !isSHA256Digest(siProfRev) {
		return nil, newRefusal(RefusalInvalidPayload)
	}
	if siStatus == "observed" {
		if _, hasReason := si["reason"]; hasReason {
			return nil, newRefusal(RefusalInvalidPayload)
		}
		siVal, ok := si["value"].(string)
		if !ok || utf8.RuneCountInString(siVal) < 1 || utf8.RuneCountInString(siVal) > 256 {
			return nil, newRefusal(RefusalInvalidPayload)
		}
	} else {
		if _, hasVal := si["value"]; hasVal {
			return nil, newRefusal(RefusalInvalidPayload)
		}
		reason, ok := si["reason"].(string)
		if !ok || !isNonEmpty512(reason) {
			return nil, newRefusal(RefusalInvalidPayload)
		}
	}
	if !checkCollectorObjMap(payload["collector"], false) {
		return nil, newRefusal(RefusalInvalidPayload)
	}

	if !hasIdentRef {
		return nil, nil
	}

	bootObj, _ := procObj["boot_id"].(map[string]any)
	bootStatus, _ := bootObj["status"].(string)
	bootVal, _ := bootObj["value"].(string)
	pidNSObj, _ := procObj["pid_numbering_namespace"].(map[string]any)
	pidNSStatus, _ := pidNSObj["status"].(string)
	pidNSVal, _ := pidNSObj["value"].(string)
	timeNSObj, _ := obs["time_namespace"].(map[string]any)
	timeNSStatus, _ := timeNSObj["status"].(string)
	timeNSVal, _ := timeNSObj["value"].(string)

	var rawStartTicks string
	if siStatus == "observed" {
		siVal, _ := si["value"].(string)
		if platform == "linux" {
			if !strings.Contains(siVal, ";ticks=") {
				if isValidU64Decimal(siVal) {
					return nil, newRefusal(RefusalUnprojectedTimeNamespace)
				}
				return nil, newRefusal(RefusalClockDomainMismatch)
			}
			rawStartTicks = siVal
		} else {
			rawStartTicks = siVal
		}
	}

	derived, err := DeriveProcessIdentifier(ProcessIdentifierInput{
		PlatformFamily: platform,
		Namespace:      ns,
		DerivationID:   ProcessIdentifierDerivationID,
		HostScope: HostScopeDescriptor{
			Namespace:     hsNS,
			Value:         hsVal,
			Derivation:    ProfileRef{ID: hsDerivID, Revision: hsDerivRev},
			Stability:     hsStab,
			CloneBehavior: hsClone,
		},
		BootIDStatus:               bootStatus,
		BootID:                     bootVal,
		PIDNumberingNamespaceState: pidNSStatus,
		PIDNumberingNamespace:      pidNSVal,
		PID:                        pidStr,
		ObserverTimeNSStatus:       timeNSStatus,
		ObserverTimeNSValue:        timeNSVal,
		StartIdentityStatus:        siStatus,
		StartIdentityProfile:       ProfileRef{ID: siProfID, Revision: siProfRev},
		RawStartTicks:              rawStartTicks,
	})
	if err != nil {
		return nil, err
	}
	return &derived, nil
}

// IdentifierPayloadSpec pairs one decoded identifier payload with its expected profile ID.
type IdentifierPayloadSpec struct {
	Payload           map[string]any
	ExpectedProfileID string
}

// ValidateIdentifierReportBundleAdmission enforces observation-only, report shape,
// necessary conditions, pinned profile revisions, payload schemas, descriptor/digest
// bindings, identifier bindings, and strict reconciliation against ONLY the validated
// supporting payloads in the bundle.
func ValidateIdentifierReportBundleAdmission(report map[string]any, payloads []IdentifierPayloadSpec) error {
	if len(payloads) == 0 {
		return newRefusal(RefusalMethodMismatch)
	}
	if report == nil {
		return newRefusal(RefusalObservationOnlyViolation)
	}
	if _, hasEval := report["evaluator"]; hasEval {
		return newRefusal(RefusalObservationOnlyViolation)
	}
	assessments, ok := report["assessments"].([]any)
	if !ok || len(assessments) != 0 {
		return newRefusal(RefusalObservationOnlyViolation)
	}
	if err := ValidateReportShape(report); err != nil {
		return newRefusal(RefusalInvalidPayload)
	}
	if err := NecessaryConditions(report, nil); err != nil {
		return newRefusal(RefusalInvalidPayload)
	}
	evList, ok := report["evidence"].([]any)
	if !ok || len(evList) == 0 {
		return newRefusal(RefusalMethodMismatch)
	}

	type scopeKey struct {
		subj string
		ns   string
	}
	seenEvIDs := map[string]struct{}{}
	hostValidated := map[scopeKey]map[string]struct{}{}
	procValidated := map[scopeKey]map[string]struct{}{}

	for _, spec := range payloads {
		var expectedMethod, expectedRev string
		switch spec.ExpectedProfileID {
		case HostIdentifierProfileID:
			expectedMethod = "os-observation"
			expectedRev = HostIdentifierProfileRevision
		case ProcessIdentifierProfileID:
			expectedMethod = "os-observation"
			expectedRev = ProcessIdentifierProfileRevision
		case HostDeclarationProfileID:
			expectedMethod = "declaration"
			expectedRev = HostDeclarationProfileRevision
		case ProcessDeclarationProfileID:
			expectedMethod = "declaration"
			expectedRev = ProcessDeclarationProfileRevision
		default:
			return newRefusal(RefusalMethodMismatch)
		}

		payloadDigest, err := CanonicalSHA256Value(spec.Payload)
		if err != nil {
			return newRefusal(RefusalCanonicalizationFailed)
		}
		var matched []map[string]any
		for _, item := range evList {
			rec, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if recDigest, _ := rec["digest"].(string); recDigest == payloadDigest {
				matched = append(matched, rec)
			}
		}
		if len(matched) == 0 {
			for _, item := range evList {
				rec, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if method, _ := rec["method"].(string); method == expectedMethod &&
					checkProfilePinMap(rec["format_profile"], spec.ExpectedProfileID, expectedRev) {
					return newRefusal(RefusalDigestMismatch)
				}
			}
			return newRefusal(RefusalMethodMismatch)
		}
		if len(matched) > 1 {
			return newRefusal(RefusalDigestMismatch)
		}
		ev := matched[0]
		evID, ok := ev["id"].(string)
		if !ok || evID == "" {
			return newRefusal(RefusalInvalidPayload)
		}
		if _, dup := seenEvIDs[evID]; dup {
			return newRefusal(RefusalDigestMismatch)
		}
		seenEvIDs[evID] = struct{}{}
		method, _ := ev["method"].(string)
		if method != expectedMethod || !checkProfilePinMap(ev["format_profile"], spec.ExpectedProfileID, expectedRev) {
			return newRefusal(RefusalMethodMismatch)
		}

		switch spec.ExpectedProfileID {
		case HostIdentifierProfileID:
			if err := ValidateHostIdentifierPayload(spec.Payload); err != nil {
				return err
			}
			subj, ns, refs, err := verifyHostIdentifierBindings(report, ev, spec.Payload)
			if err != nil {
				return err
			}
			k := scopeKey{subj: subj, ns: ns}
			if hostValidated[k] == nil {
				hostValidated[k] = map[string]struct{}{}
			}
			for id := range refs {
				hostValidated[k][id] = struct{}{}
			}
		case HostDeclarationProfileID:
			props, err := ValidateHostDeclarationPayload(spec.Payload)
			if err != nil {
				return err
			}
			ns, _ := spec.Payload["namespace"].(string)
			derived, _, err := DeriveHostDeclaration(ns, props)
			if err != nil {
				return err
			}
			if err := verifyDeclaredIdentifierBinding(report, ev, spec.Payload, derived.Value, derived.Derivation, true); err != nil {
				return err
			}
		case ProcessIdentifierProfileID:
			expectedProcIdent, err := ValidateProcessIdentifierPayload(spec.Payload)
			if err != nil {
				return err
			}
			subj, ns, claimed, err := verifyProcessIdentifierBindings(report, ev, spec.Payload, expectedProcIdent)
			if err != nil {
				return err
			}
			k := scopeKey{subj: subj, ns: ns}
			if procValidated[k] == nil {
				procValidated[k] = map[string]struct{}{}
			}
			if claimed != "" {
				procValidated[k][claimed] = struct{}{}
			}
		case ProcessDeclarationProfileID:
			props, err := ValidateProcessDeclarationPayload(spec.Payload)
			if err != nil {
				return err
			}
			ns, _ := spec.Payload["namespace"].(string)
			derived, _, err := DeriveProcessDeclaration(ns, props)
			if err != nil {
				return err
			}
			if err := verifyDeclaredIdentifierBinding(report, ev, spec.Payload, derived.Value, derived.Derivation, false); err != nil {
				return err
			}
		}
	}

	if arr, ok := report["identifiers"].([]any); ok {
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			id, _ := m["id"].(string)
			subj, _ := m["subject_ref"].(string)
			ns, _ := m["namespace"].(string)
			d, _ := m["derivation"].(map[string]any)
			dID, _ := d["id"].(string)
			k := scopeKey{subj: subj, ns: ns}

			if isHostIdentifierDerivation(dID) {
				if allowed, checked := hostValidated[k]; checked {
					if _, ok := allowed[id]; !ok {
						return newRefusal(RefusalIdentifierBindingMismatch)
					}
				}
			}
			if dID == ProcessIdentifierDerivationID {
				if allowed, checked := procValidated[k]; checked {
					if _, ok := allowed[id]; !ok {
						return newRefusal(RefusalIdentifierBindingMismatch)
					}
				}
			}
		}
	}
	return nil
}

// ValidateIdentifierReportAdmission enforces observation-only, report shape,
// necessary conditions, pinned profile revision, payload schema, descriptor/digest
// binding, identifier binding, and semantic admission for a single payload in one
// of the four identifier profiles.
func ValidateIdentifierReportAdmission(report, payload map[string]any, expectedProfileID string) error {
	return ValidateIdentifierReportBundleAdmission(report, []IdentifierPayloadSpec{
		{Payload: payload, ExpectedProfileID: expectedProfileID},
	})
}

func isValidProcessHostScope(platform string, hs HostScopeDescriptor) bool {
	if err := ValidateNamespace(hs.Namespace); err != nil {
		return false
	}
	if !isNonEmpty512(hs.Value) || strings.ContainsRune(hs.Value, 0) ||
		!isNonEmpty512(hs.Derivation.ID) || strings.ContainsRune(hs.Derivation.ID, 0) ||
		!isSHA256Digest(hs.Derivation.Revision) ||
		!IsEstablishedStability(hs.Stability) {
		return false
	}
	if _, ok := identCloneBehaviors[hs.CloneBehavior]; !ok {
		return false
	}
	if hs.Derivation.ID == HostDeclarationDerivationID ||
		hs.Derivation.ID == ProcessDeclarationDerivationID ||
		hs.Derivation.ID == ProcessIdentifierDerivationID {
		return false
	}
	if hs.Derivation.ID == HostCompositeDerivationID {
		if !isSHA256Digest(hs.Value) {
			return false
		}
		switch platform {
		case "linux":
			return hs.Stability == "installation" && hs.CloneBehavior == "copyable"
		case "macos":
			return hs.Stability == "device" && hs.CloneBehavior == "unknown"
		default:
			return false
		}
	}
	for _, src := range []HostSource{
		HostSourceMachineID, HostSourceDMIProductUUID, HostSourceIOPlatformUUID,
		HostSourceContainerID, HostSourceSMBIOSUUID, HostSourceMachineGUID,
	} {
		if hs.Derivation.ID == src.DerivationID() {
			if !isSHA256Digest(hs.Value) || src == HostSourceContainerID || src == HostSourceSMBIOSUUID || src == HostSourceMachineGUID || !sourceAllowedOnPlatform(platform, src) {
				return false
			}
			return hs.Stability == src.Stability() && hs.CloneBehavior == src.CloneBehavior()
		}
	}
	return !strings.HasPrefix(hs.Derivation.ID, "urn:3leaps:identity-evidence:")
}

func sourceAllowedOnPlatform(platform string, src HostSource) bool {
	switch platform {
	case "linux":
		return src == HostSourceMachineID || src == HostSourceDMIProductUUID || src == HostSourceContainerID
	case "macos":
		return src == HostSourceIOPlatformUUID
	case "windows":
		return src == HostSourceSMBIOSUUID || src == HostSourceMachineGUID
	default:
		return false
	}
}

func isHostIdentifierDerivation(id string) bool {
	if id == HostCompositeDerivationID {
		return true
	}
	for _, s := range []HostSource{
		HostSourceMachineID, HostSourceDMIProductUUID, HostSourceIOPlatformUUID,
		HostSourceContainerID, HostSourceSMBIOSUUID, HostSourceMachineGUID,
	} {
		if s.DerivationID() == id {
			return true
		}
	}
	return false
}

func findReportIdentifier(report map[string]any, id string) map[string]any {
	arr, ok := report["identifiers"].([]any)
	if !ok {
		return nil
	}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if s, _ := m["id"].(string); s == id {
			return m
		}
	}
	return nil
}

func verifyDeclaredIdentifierBinding(report, ev, payload map[string]any, expectedVal string, expectedDeriv ProfileRef, isHostDeclaration bool) error {
	if ev["collected_at"] != payload["declared_at"] {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	evSubj, ok := ev["subject_ref"].(string)
	if !ok || evSubj == "" {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	var subjKind string
	if arr, ok := report["subjects"].([]any); ok {
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok && m["id"] == evSubj {
				subjKind, _ = m["kind"].(string)
				break
			}
		}
	}
	if isHostDeclaration {
		if _, ok := identHostSubjectKinds[subjKind]; !ok {
			return newRefusal(RefusalIdentifierBindingMismatch)
		}
	} else if subjKind != "process" {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	iref, _ := payload["identifier_ref"].(string)
	if evIRef, has := ev["identifier_ref"].(string); has && evIRef != iref {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	ident := findReportIdentifier(report, iref)
	if ident == nil {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	ns, _ := payload["namespace"].(string)
	idNS, _ := ident["namespace"].(string)
	idVal, _ := ident["value"].(string)
	if ident["subject_ref"] != evSubj ||
		idNS != ns ||
		idVal != expectedVal ||
		!checkProfilePinMap(ident["derivation"], expectedDeriv.ID, expectedDeriv.Revision) ||
		ident["stability"] != "unknown" ||
		ident["clone_behavior"] != "copyable" {
		return newRefusal(RefusalIdentifierBindingMismatch)
	}
	return nil
}

func verifyHostIdentifierBindings(report, ev, payload map[string]any) (string, string, map[string]struct{}, error) {
	if ev["collected_at"] != payload["observed_at"] {
		return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
	}
	evSubj, ok := ev["subject_ref"].(string)
	if !ok || evSubj == "" {
		return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
	}
	subjects := map[string]map[string]any{}
	if arr, ok := report["subjects"].([]any); ok {
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					subjects[id] = m
				}
			}
		}
	}
	if sm, ok := subjects[evSubj]; !ok || sm["kind"] != payload["host_subject_kind"] {
		return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
	}

	ns, _ := payload["namespace"].(string)
	validatedRefs := map[string]struct{}{}
	if sources, ok := payload["sources"].([]any); ok {
		for _, item := range sources {
			sp, _ := item.(map[string]any)
			if status, _ := sp["status"].(string); status == "observed" {
				srcSlug, _ := sp["source"].(string)
				src, ok := ParseHostSource(srcSlug)
				if !ok {
					return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
				}
				iref, _ := sp["identifier_ref"].(string)
				ident := findReportIdentifier(report, iref)
				if ident == nil {
					return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
				}
				idNS, _ := ident["namespace"].(string)
				idVal, _ := ident["value"].(string)
				if ident["subject_ref"] != evSubj ||
					idNS != ns ||
					!isSHA256Digest(idVal) ||
					!checkProfilePinMap(ident["derivation"], src.DerivationID(), HostIdentifierProfileRevision) ||
					ident["stability"] != src.Stability() ||
					ident["clone_behavior"] != src.CloneBehavior() {
					return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
				}
				validatedRefs[iref] = struct{}{}
			}
		}
	}
	comp, _ := payload["composite"].(map[string]any)
	if status, _ := comp["status"].(string); status == "observed" {
		iref, _ := comp["identifier_ref"].(string)
		ident := findReportIdentifier(report, iref)
		if ident == nil {
			return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
		}
		expectedStab := "unknown"
		expectedClone := "unknown"
		if arr, ok := comp["sources"].([]any); ok && len(arr) > 0 {
			for i, item := range arr {
				sSlug, _ := item.(string)
				src, _ := ParseHostSource(sSlug)
				if i == 0 || stabilityRank(src.Stability()) < stabilityRank(expectedStab) {
					expectedStab = src.Stability()
				}
				if i == 0 || cloneBehaviorRank(src.CloneBehavior()) > cloneBehaviorRank(expectedClone) {
					expectedClone = src.CloneBehavior()
				}
			}
		}
		idNS, _ := ident["namespace"].(string)
		idVal, _ := ident["value"].(string)
		if ident["subject_ref"] != evSubj ||
			idNS != ns ||
			!isSHA256Digest(idVal) ||
			!checkProfilePinMap(ident["derivation"], HostCompositeDerivationID, HostIdentifierProfileRevision) ||
			ident["stability"] != expectedStab ||
			ident["clone_behavior"] != expectedClone {
			return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
		}
		validatedRefs[iref] = struct{}{}
	}

	if evIRef, has := ev["identifier_ref"].(string); has {
		if _, ok := validatedRefs[evIRef]; !ok {
			return "", "", nil, newRefusal(RefusalIdentifierBindingMismatch)
		}
	}
	return evSubj, ns, validatedRefs, nil
}

func verifyProcessIdentifierBindings(report, ev, payload map[string]any, expected *ObservedProcessIdentifier) (string, string, string, error) {
	if ev["collected_at"] != payload["observed_at"] {
		return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
	}
	subjects := map[string]map[string]any{}
	if arr, ok := report["subjects"].([]any); ok {
		for _, item := range arr {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["id"].(string); ok {
					subjects[id] = m
				}
			}
		}
	}
	procObj, _ := payload["process"].(map[string]any)
	procSubj, _ := procObj["subject_ref"].(string)
	if ev["subject_ref"] != procSubj {
		return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
	}
	if sm, ok := subjects[procSubj]; !ok || sm["kind"] != "process" {
		return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
	}
	hs, _ := payload["host_scope"].(map[string]any)
	if hsRef, ok := hs["identifier_ref"].(string); ok && hsRef != "" {
		hsIdent := findReportIdentifier(report, hsRef)
		if hsIdent == nil {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
		sr, _ := hsIdent["subject_ref"].(string)
		sm := subjects[sr]
		kind, _ := sm["kind"].(string)
		if _, ok := identHostSubjectKinds[kind]; !ok {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
		for _, k := range []string{"namespace", "value", "derivation", "stability", "clone_behavior"} {
			if !JSONEqual(hsIdent[k], hs[k]) {
				return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
			}
		}
	}
	procNS, _ := payload["namespace"].(string)
	var claimedRef string
	if iref, ok := payload["identifier_ref"].(string); ok && expected != nil {
		if evIRef, has := ev["identifier_ref"].(string); has && evIRef != iref {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
		ident := findReportIdentifier(report, iref)
		if ident == nil {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
		if ident["namespace"] != expected.Namespace ||
			ident["value"] != expected.Value ||
			!checkProfilePinMap(ident["derivation"], expected.Derivation.ID, expected.Derivation.Revision) ||
			ident["stability"] != "process" ||
			ident["clone_behavior"] != "unknown" ||
			ident["subject_ref"] != procSubj {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
		claimedRef = iref
	} else {
		// Probe-only path: refuse if descriptor claims a process identifier.
		if _, hasIRef := ev["identifier_ref"]; hasIRef {
			return "", "", "", newRefusal(RefusalIdentifierBindingMismatch)
		}
	}
	return procSubj, procNS, claimedRef, nil
}

// BuildObservationOnlyReportEnvelope builds an observation-only
// identity-evidence/v0 report map conforming to report.schema.json
// (always assessments: [], no evaluator).
func BuildObservationOnlyReportEnvelope(
	reportID, createdAt string,
	producer ReportProducer,
	subjects []any,
	identifiers []any,
	evidenceRecords []any,
) map[string]any {
	if subjects == nil {
		subjects = []any{}
	}
	if identifiers == nil {
		identifiers = []any{}
	}
	if evidenceRecords == nil {
		evidenceRecords = []any{}
	}
	return map[string]any{
		"contract":   IdentityEvidenceContract,
		"report_id":  reportID,
		"created_at": createdAt,
		"producer": map[string]any{
			"name":     producer.Name,
			"revision": producer.Revision,
		},
		"subjects":      subjects,
		"identifiers":   identifiers,
		"evidence":      evidenceRecords,
		"assessments":   []any{},
		"capabilities":  []any{},
		"keys":          []any{},
		"claims":        []any{},
		"input_reports": []any{},
	}
}

func writeLP(buf *bytes.Buffer, s string) {
	writeLPBytes(buf, []byte(s))
}

func checkedUint32Len(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		panic("evidence: length exceeds uint32")
	}
	return uint32(n)
}

func writeLPBytes(buf *bytes.Buffer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], checkedUint32Len(len(b)))
	buf.Write(lenBuf[:])
	buf.Write(b)
}

func stabilityRank(s string) int {
	switch s {
	case "unknown":
		return 0
	case "process":
		return 1
	case "boot":
		return 2
	case "installation":
		return 3
	case "enrollment":
		return 4
	case "device":
		return 5
	default:
		return 0
	}
}

func cloneBehaviorRank(c string) int {
	switch c {
	case "device-bound":
		return 0
	case "regenerated":
		return 1
	case "copyable":
		return 2
	case "unknown":
		return 3
	default:
		return 3
	}
}

func isAllWhitespace(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func isLowerHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func isLowerHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLowerHexChar(s[i]) {
			return false
		}
	}
	return true
}

func isCanonicalLowerUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !isLowerHexChar(c) {
			return false
		}
	}
	return true
}

func isAllHexChar(s string, target byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '-' && s[i] != target {
			return false
		}
	}
	return true
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

func validateDeclaredString(s string) error {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxDeclaredStringScalars || strings.ContainsRune(s, 0) || strings.TrimSpace(s) != s {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	return nil
}

func asciiToLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeStrictJSONObject(data []byte) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, newRefusal(RefusalInvalidDeclaredProperty)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return nil, newRefusal(RefusalInvalidDeclaredProperty)
	}
	return m, nil
}

func decodeStrictStringMap(raw json.RawMessage) (map[string]string, error) {
	obj, err := decodeStrictJSONObject(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		if isJSONNull(v) {
			return nil, newRefusal(RefusalInvalidDeclaredProperty)
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return nil, newRefusal(RefusalInvalidDeclaredProperty)
		}
		out[k] = s
	}
	return out, nil
}

func validateDeclaredLabels(labels map[string]string) error {
	if len(labels) > MaxDeclarationLabels {
		return newRefusal(RefusalTooManyLabels)
	}
	for k, v := range labels {
		if err := validateDeclaredString(k); err != nil {
			return err
		}
		if err := validateDeclaredString(v); err != nil {
			return err
		}
	}
	return nil
}

func isValidU64Decimal(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

func isValidNSToken(s, prefix string) bool {
	rest, ok := strings.CutPrefix(s, prefix+":")
	if !ok {
		return false
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return false
	}
	okU32 := func(x string) bool {
		if x == "" || (len(x) > 1 && x[0] == '0') {
			return false
		}
		for i := 0; i < len(x); i++ {
			if x[i] < '0' || x[i] > '9' {
				return false
			}
		}
		_, err := strconv.ParseUint(x, 10, 32)
		return err == nil
	}
	return okU32(parts[0]) && okU32(parts[1]) && isValidU64Decimal(parts[2])
}

func isValidMacOSStartTime(s string) bool {
	secs, usecs, ok := strings.Cut(s, ".")
	if !ok || len(usecs) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if usecs[i] < '0' || usecs[i] > '9' {
			return false
		}
	}
	if secs == "" || (len(secs) > 1 && secs[0] == '0') {
		return false
	}
	for i := 0; i < len(secs); i++ {
		if secs[i] < '0' || secs[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseInt(secs, 10, 64)
	return err == nil && n >= 0
}

func isDeclarationSide(side HostCompareSide) bool {
	if side.Method == "declaration" {
		return true
	}
	return side.FormatProfile == HostDeclarationProfileID || side.FormatProfile == ProcessDeclarationProfileID
}

func isObservedHostSide(side HostCompareSide) bool {
	if side.Method != "os-observation" {
		return false
	}
	if side.FormatProfile != "" && side.FormatProfile != HostIdentifierProfileID {
		return false
	}
	return true
}

func equalSortedStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func containsString(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}
