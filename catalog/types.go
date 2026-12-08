// SPDX-License-Identifier: MIT OR Apache-2.0

package catalog

// Platform is a target platform for catalog lookups. Signal numbers are
// resolved against an explicit platform; there is no universal POSIX integer
// table. The Linux table covers the amd64/arm64 ABI only. Windows has no
// POSIX signal numbers.
type Platform string

// Platforms in contract order.
const (
	Linux   Platform = "linux"
	Darwin  Platform = "darwin"
	FreeBSD Platform = "freebsd"
	Windows Platform = "windows"
)

// ParsePlatform accepts the exact contract spelling. Anything else is
// ErrUnknownPlatform.
func ParsePlatform(value string) (Platform, error) {
	switch Platform(value) {
	case Linux, Darwin, FreeBSD, Windows:
		return Platform(value), nil
	}
	return "", ErrUnknownPlatform
}

// UnixTriple holds one value per Unix platform in the catalog.
type UnixTriple struct {
	Linux   int
	Darwin  int
	FreeBSD int
}

// Get returns the value for p, or false for Windows and unknown platforms.
func (t UnixTriple) Get(p Platform) (int, bool) {
	switch p {
	case Linux:
		return t.Linux, true
	case Darwin:
		return t.Darwin, true
	case FreeBSD:
		return t.FreeBSD, true
	}
	return 0, false
}

// UnixSupport says whether a Unix platform supports a signal natively.
type UnixSupport string

// Unix support levels.
const (
	UnixNative      UnixSupport = "native"
	UnixUnsupported UnixSupport = "unsupported"
)

// WindowsSupport is Windows support for a signal. There is no native level:
// Windows has no POSIX signals. Mapped means mapped under a named convention,
// not native runtime support.
type WindowsSupport string

// Windows support levels.
const (
	WindowsMapped      WindowsSupport = "mapped"
	WindowsUnsupported WindowsSupport = "unsupported"
)

// PlatformSupport is per-platform support for a signal.
type PlatformSupport struct {
	Linux   UnixSupport
	Darwin  UnixSupport
	FreeBSD UnixSupport
	Windows WindowsSupport
}

// SignalCapabilities are delivery capabilities. Catalog membership is not
// permission to register a handler: a non-catchable signal (SIGKILL) cannot be
// received.
type SignalCapabilities struct {
	Sendable  bool
	Catchable bool
}

// WindowsMappingKind is the kind of a Windows mapping.
type WindowsMappingKind string

// Windows mapping kinds.
const (
	// WindowsMappingConsoleEvent is a console control event under a named
	// convention (fulmen-v1). Only SIGINT -> CTRL_C_EVENT agrees across
	// language runtimes.
	WindowsMappingConsoleEvent WindowsMappingKind = "console_event"
	// WindowsMappingTerminateProcess is the process-termination mechanism
	// (sending only; not catchable).
	WindowsMappingTerminateProcess WindowsMappingKind = "terminate_process"
)

// WindowsMapping is a signal's Windows mapping. Convention, Event and
// EventCode are set for console events; API for process termination.
type WindowsMapping struct {
	Kind       WindowsMappingKind
	Convention string
	Event      string
	EventCode  int
	API        string
}

// DoubleTapDefaults are overridable double-tap defaults for a signal.
type DoubleTapDefaults struct {
	WindowSeconds int
	ExitCode      int
	Overridable   bool
}

// Signal is a signal record.
type Signal struct {
	ID                         string
	Name                       string
	Aliases                    []string
	Description                string
	Capabilities               SignalCapabilities
	PlatformNumbers            UnixTriple
	PlatformSupport            PlatformSupport
	WindowsMapping             *WindowsMapping
	ShellPresentationExitCodes UnixTriple
	DoubleTapDefaults          *DoubleTapDefaults
}

// Number returns the native signal number on p. It returns false on Windows
// (no POSIX numbers), where the platform does not support the signal, and for
// a Platform value that is not one of the declared constants. Use
// ParsePlatform to tell an unknown platform apart from missing support.
func (s *Signal) Number(p Platform) (int, bool) {
	var support UnixSupport
	switch p {
	case Linux:
		support = s.PlatformSupport.Linux
	case Darwin:
		support = s.PlatformSupport.Darwin
	case FreeBSD:
		support = s.PlatformSupport.FreeBSD
	default:
		return 0, false
	}
	if support != UnixNative {
		return 0, false
	}
	return s.PlatformNumbers.Get(p)
}

// WindowsConsoleEvent is a Windows console control event named by the catalog.
type WindowsConsoleEvent struct {
	Name string
	Code int
}

// ExitCategory is an exit-code category with its inclusive code range.
type ExitCategory struct {
	ID          string
	Name        string
	Description string
	Min         int
	Max         int
}

// ExitCode is a Fulmen exit-code profile row. SignalID is empty when the code
// has no signal reference.
type ExitCode struct {
	Code           int
	Name           string
	Category       string
	Aliases        []string
	Description    string
	SignalID       string
	RangeException bool
}

// ShellProjection holds a signal's 128 + N shell presentation codes.
type ShellProjection struct {
	SignalID     string
	SignalName   string
	ExitCodeName string
	Codes        UnixTriple
}

// ShellPresentation is the 128 + N shell presentation convention. It is a
// lossy projection: an observed exit code of 143 does not prove SIGTERM
// termination.
type ShellPresentation struct {
	Offset            int
	Lossy             bool
	Semantics         string
	Description       string
	SignalProjections []ShellProjection
}

// MappingQuality is the quality of a directional profile mapping.
type MappingQuality string

// Mapping qualities.
const (
	QualityExact   MappingQuality = "exact"
	QualityPartial MappingQuality = "partial"
)

// MappedCode is the target of a directional profile mapping.
type MappedCode struct {
	Code       int
	Name       string
	Quality    MappingQuality
	Invertible bool
}

// CompatibilityNote records how a legacy implementation differed.
type CompatibilityNote struct {
	Implementation string
	LegacyBehavior string
	Disposition    string
}

// BsdCode is a BSD sysexits.h code.
type BsdCode struct {
	Code        int
	Name        string
	Description string
}

// BsdToFulmen is a BSD-to-Fulmen mapping row. A nil Target means explicitly
// unmapped.
type BsdToFulmen struct {
	BsdCode            int
	BsdName            string
	Target             *MappedCode
	Notes              string
	CompatibilityNotes []CompatibilityNote
}

// FulmenToBsd is a Fulmen-to-BSD mapping row. A nil Target means explicitly
// unmapped.
type FulmenToBsd struct {
	FulmenCode         int
	FulmenName         string
	Target             *MappedCode
	Notes              string
	CompatibilityNotes []CompatibilityNote
}

// NumericCoincidence is a code where both profiles assign a name. A shared
// number does not imply a shared meaning.
type NumericCoincidence struct {
	Code       int
	FulmenName string
	BsdName    string
	Equivalent bool
	Notes      string
}

// BsdSysexits is the BSD sysexits.h profile and its directional mappings.
type BsdSysexits struct {
	ProfileID           string
	Description         string
	Codes               []BsdCode
	BsdToFulmen         []BsdToFulmen
	FulmenToBsd         []FulmenToBsd
	NumericCoincidences []NumericCoincidence
}

// CatalogSource records the pinned export the tables were generated from.
type CatalogSource struct {
	Repository      string
	Ref             string
	Commit          string
	Contract        string
	ContractVersion string
	ManifestDigest  string
}

// Error is a catalog lookup error. Error() returns the contract error
// spelling used by the conformance vectors.
type Error string

func (e Error) Error() string { return string(e) }

// Catalog lookup errors.
const (
	ErrUnknownSignal                Error = "unknown_signal"
	ErrUnknownSignalNumber          Error = "unknown_signal_number"
	ErrUnsupportedPlatformNumbering Error = "unsupported_platform_numbering"
	ErrUnknownPlatform              Error = "unknown_platform"
	ErrUnknownExitCode              Error = "unknown_exit_code"
	// ErrUnknownProfile and ErrUnknownObservedKind are not contract codes.
	// They are shared by this package and the Python and TypeScript bindings
	// for open-string arguments that Rust's closed enums cannot hold.
	ErrUnknownProfile      Error = "unknown_profile"
	ErrUnknownObservedKind Error = "unknown_observed_kind"
)
