// SPDX-License-Identifier: MIT OR Apache-2.0

package evidence

import (
	"bytes"
	"encoding/binary"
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
	ProcessIdentifierProfileRevision = "sha256:5eb580be9d25f03f1b2fa30da5f728ec2f3a14f608830cd9263ce86ee9e66077"
	ProcessIdentifierDerivationID    = "urn:3leaps:identity-evidence:process-incarnation:v0"

	ProcessDeclarationProfileID       = "urn:3leaps:identity-evidence:process-declaration:v0"
	ProcessDeclarationProfileRevision = "sha256:a1fc2f0ac8f4135ab3314f5e76c5478c7d996ac38803febfe264d72e7742745a"
	ProcessDeclarationDerivationID    = "urn:3leaps:identity-evidence:process-declaration-token:v0"

	HostCompositeDerivationID = "urn:3leaps:identity-evidence:host-composite:v0"

	MacOSKinfoStartTimeProfileID = "urn:3leaps:identity-evidence:start-identity:macos-kinfo-starttime:v0"
	WindowsFiletimeProfileID     = "urn:3leaps:identity-evidence:start-identity:windows-filetime:v0"
	StartIdentityProfileRevision = "sha256:8a4347fcec0ad51874f28c6c1dfc6ca0888e9ccf2e25f239ba46b9be9d3749cb"

	MaxNamespaceScalars  = 512
	MaxDeclarationLabels = 32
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
type HostDeclarationProperties struct {
	Platform         string            `json:"platform"`
	HostName         string            `json:"host_name"`
	AccountOrProject string            `json:"account_or_project,omitempty"`
	Region           string            `json:"region,omitempty"`
	Labels           map[string]string `json:"labels,omitempty"`
}

// ProcessDeclarationProperties holds closed declared_properties for process-declaration:v0.
type ProcessDeclarationProperties struct {
	WorkloadName      string            `json:"workload_name"`
	IncarnationRef    string            `json:"incarnation_ref"`
	HostIdentifierRef string            `json:"host_identifier_ref,omitempty"`
	StartedAt         string            `json:"started_at,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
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

// ReportProducer holds producer metadata for observation-only report envelopes.
type ReportProducer struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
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
	trimmedLower := strings.ToLower(strings.TrimSpace(stripped))
	if _, ok := knownPlaceholders[trimmedLower]; ok {
		return "", newRefusal(RefusalKnownPlaceholder)
	}

	candidate := stripped
	if source == HostSourceIOPlatformUUID {
		candidate = strings.ToLower(stripped)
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
		val, ok := observedSources[src]
		if !ok {
			return ObservedHostIdentifier{}, newRefusal(RefusalBaseTierSourceUnavailable)
		}
		pairs = append(pairs, pair{src: src, val: val})
	}
	sort.Slice(pairs, func(i, j int) bool { return string(pairs[i].src) < string(pairs[j].src) })

	var buf bytes.Buffer
	buf.Write(domainHostComposite)
	writeLP(&buf, namespace)
	writeLP(&buf, HostCompositeDerivationID)
	writeLP(&buf, platformFamily)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], uint32(len(pairs)))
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

// DeriveHostDeclaration derives a DeclaredHostIdentifier (host-declaration:v0)
// and returns the identifier plus its RFC 8785 JCS declared_properties bytes.
func DeriveHostDeclaration(namespace string, props HostDeclarationProperties) (DeclaredHostIdentifier, []byte, error) {
	if err := ValidateNamespace(namespace); err != nil {
		return DeclaredHostIdentifier{}, nil, err
	}
	if err := validateDeclaredString(props.Platform); err != nil {
		return DeclaredHostIdentifier{}, nil, err
	}
	if err := validateDeclaredString(props.HostName); err != nil {
		return DeclaredHostIdentifier{}, nil, err
	}
	if props.AccountOrProject != "" {
		if err := validateDeclaredString(props.AccountOrProject); err != nil {
			return DeclaredHostIdentifier{}, nil, err
		}
	}
	if props.Region != "" {
		if err := validateDeclaredString(props.Region); err != nil {
			return DeclaredHostIdentifier{}, nil, err
		}
	}
	if props.Labels != nil {
		if err := validateDeclaredLabels(props.Labels); err != nil {
			return DeclaredHostIdentifier{}, nil, err
		}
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
	if err := validateDeclaredString(props.WorkloadName); err != nil {
		return DeclaredProcessIdentifier{}, nil, err
	}
	if err := validateDeclaredString(props.IncarnationRef); err != nil {
		return DeclaredProcessIdentifier{}, nil, err
	}
	if props.HostIdentifierRef != "" {
		if err := validateDeclaredString(props.HostIdentifierRef); err != nil {
			return DeclaredProcessIdentifier{}, nil, err
		}
	}
	if props.StartedAt != "" {
		if err := validateDeclaredString(props.StartedAt); err != nil {
			return DeclaredProcessIdentifier{}, nil, err
		}
		if _, ok := ParseStrictUTCUnix(props.StartedAt); !ok {
			return DeclaredProcessIdentifier{}, nil, newRefusal(RefusalInvalidDeclaredProperty)
		}
	}
	if props.Labels != nil {
		if err := validateDeclaredLabels(props.Labels); err != nil {
			return DeclaredProcessIdentifier{}, nil, err
		}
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
	if input.DerivationID == "" || strings.ContainsRune(input.DerivationID, 0) {
		return ObservedProcessIdentifier{}, newRefusal(RefusalInvalidDerivationID)
	}
	if !IsEstablishedStability(input.HostScope.Stability) {
		return ObservedProcessIdentifier{}, newRefusal(RefusalUnestablishedHostScope)
	}
	switch input.PlatformFamily {
	case "windows":
		return ObservedProcessIdentifier{}, newRefusal(RefusalWindowsCollectorNotQualified)
	case "linux", "macos":
	default:
		return ObservedProcessIdentifier{}, newRefusal(RefusalUnsupportedPlatform)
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

// ValidateIdentifierReportAdmission enforces observation-only and
// method-separation invariants on a report map for one of the four identifier
// profiles.
func ValidateIdentifierReportAdmission(report map[string]any, expectedProfileID string) error {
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
	var expectedMethod string
	switch expectedProfileID {
	case HostIdentifierProfileID, ProcessIdentifierProfileID:
		expectedMethod = "os-observation"
	case HostDeclarationProfileID, ProcessDeclarationProfileID:
		expectedMethod = "declaration"
	default:
		return newRefusal(RefusalMethodMismatch)
	}
	evList, ok := report["evidence"].([]any)
	if !ok || len(evList) == 0 {
		return newRefusal(RefusalMethodMismatch)
	}
	for _, item := range evList {
		rec, ok := item.(map[string]any)
		if !ok {
			return newRefusal(RefusalMethodMismatch)
		}
		method, _ := rec["method"].(string)
		fp, _ := rec["format_profile"].(map[string]any)
		fpID, _ := fp["id"].(string)
		if method != expectedMethod || fpID != expectedProfileID {
			return newRefusal(RefusalMethodMismatch)
		}
	}
	return nil
}

// BuildObservationOnlyReportEnvelope builds an observation-only
// identity-evidence/v0 report map (assessments: [], no evaluator).
func BuildObservationOnlyReportEnvelope(
	reportID, producedAt string,
	producer ReportProducer,
	subject map[string]any,
	identifiers []any,
	evidenceRecords []any,
) map[string]any {
	if identifiers == nil {
		identifiers = []any{}
	}
	if evidenceRecords == nil {
		evidenceRecords = []any{}
	}
	return map[string]any{
		"contract":    IdentityEvidenceContract,
		"report_id":   reportID,
		"produced_at": producedAt,
		"producer": map[string]any{
			"name":     producer.Name,
			"version":  producer.Version,
			"revision": producer.Revision,
		},
		"subject":     subject,
		"identifiers": identifiers,
		"evidence":    evidenceRecords,
		"assessments": []any{},
	}
}

func writeLP(buf *bytes.Buffer, s string) {
	writeLPBytes(buf, []byte(s))
}

func writeLPBytes(buf *bytes.Buffer, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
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
	if s == "" || !utf8.ValidString(s) || strings.ContainsRune(s, 0) || strings.TrimSpace(s) != s {
		return newRefusal(RefusalInvalidDeclaredProperty)
	}
	return nil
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
