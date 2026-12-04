// SPDX-License-Identifier: MIT OR Apache-2.0

// Package catalog holds process reference data for sysprims: signals and exit
// codes.
//
// The tables are generated from the pinned 3leaps crucible
// contract: process-catalog/v0 export (see Source) and compiled in as data.
// This package has no OS dependencies: no os/signal, no syscalls, no I/O, no
// goroutines and no handler installation. Sending and receiving signals live
// in package signal. It is the pure-Go twin of crates/sysprims-catalog.
//
// Three exit concepts stay separate: observed termination, the lossy 128 + N
// shell presentation (InterpretObservedExit), and application exit profiles
// (Fulmen, BSD sysexits; CompareProfileCode). A shared number never implies a
// shared meaning.
//
// Returned records point into package tables. Treat them as read-only.
package catalog

// Signals returns all signals, sorted by ID ascending (contract order).
func Signals() []Signal { return signals }

// WindowsConsoleEvents returns the console control events named by the
// catalog, by code ascending.
func WindowsConsoleEvents() []WindowsConsoleEvent { return windowsConsoleEvents }

// SignalByID returns the signal with this exact ID ("term").
func SignalByID(id string) (*Signal, bool) {
	for i := range signals {
		if signals[i].ID == id {
			return &signals[i], true
		}
	}
	return nil, false
}

// SignalByName returns the signal with this exact canonical name ("SIGTERM").
func SignalByName(name string) (*Signal, bool) {
	for i := range signals {
		if signals[i].Name == name {
			return &signals[i], true
		}
	}
	return nil, false
}

// ResolveSignalName resolves a user-supplied signal name. Leading and trailing
// ASCII whitespace is ignored and matching is ASCII case-insensitive. It
// accepts the canonical name ("SIGTERM"), an alias ("TERM") or the ID
// ("term").
func ResolveSignalName(query string) (*Signal, error) {
	q := trimASCIISpace(query)
	if q == "" {
		return nil, ErrUnknownSignal
	}
	for i := range signals {
		s := &signals[i]
		if equalFoldASCII(s.Name, q) || equalFoldASCII(s.ID, q) {
			return s, nil
		}
		for _, a := range s.Aliases {
			if equalFoldASCII(a, q) {
				return s, nil
			}
		}
	}
	return nil, ErrUnknownSignal
}

// ResolveSignalNumber resolves a native signal number on an explicit
// platform. Windows returns ErrUnsupportedPlatformNumbering.
func ResolveSignalNumber(p Platform, number int) (*Signal, error) {
	if p == Windows {
		return nil, ErrUnsupportedPlatformNumbering
	}
	if _, err := ParsePlatform(string(p)); err != nil {
		return nil, err
	}
	for i := range signals {
		if n, ok := signals[i].Number(p); ok && n == number {
			return &signals[i], nil
		}
	}
	return nil, ErrUnknownSignalNumber
}

// MatchSignalNames returns the canonical names of signals matching a glob
// pattern, in contract order. '*' matches any run and '?' one byte. Matching
// is ASCII case-insensitive against the name, the ID and each alias.
// Surrounding ASCII whitespace is ignored; an empty pattern matches nothing.
func MatchSignalNames(pattern string) []string {
	p := trimASCIISpace(pattern)
	out := []string{}
	if p == "" {
		return out
	}
	for i := range signals {
		s := &signals[i]
		hit := globMatchFoldASCII(p, s.Name) || globMatchFoldASCII(p, s.ID)
		for _, a := range s.Aliases {
			hit = hit || globMatchFoldASCII(p, a)
		}
		if hit {
			out = append(out, s.Name)
		}
	}
	return out
}

// ExitCodes returns the Fulmen exit-code profile rows, by code ascending.
func ExitCodes() []ExitCode { return exitCodes }

// ExitCategories returns the exit-code categories, by range ascending.
func ExitCategories() []ExitCategory { return exitCategories }

// ShellPresentationConvention returns the 128 + N shell presentation
// convention.
func ShellPresentationConvention() *ShellPresentation { return &shellPresentation }

// BsdSysexitsProfile returns the BSD sysexits.h profile.
func BsdSysexitsProfile() *BsdSysexits { return &bsdSysexits }

// ExitCodeByCode returns the Fulmen profile row for a numeric code.
func ExitCodeByCode(code int) (*ExitCode, error) {
	for i := range exitCodes {
		if exitCodes[i].Code == code {
			return &exitCodes[i], nil
		}
	}
	return nil, ErrUnknownExitCode
}

// ExitCodeByName returns the Fulmen profile row for an exact name or alias
// ("EXIT_SIGINT").
func ExitCodeByName(name string) (*ExitCode, error) {
	for i := range exitCodes {
		e := &exitCodes[i]
		if e.Name == name {
			return e, nil
		}
		for _, a := range e.Aliases {
			if a == name {
				return e, nil
			}
		}
	}
	return nil, ErrUnknownExitCode
}

// MapBsdToFulmen maps a BSD sysexits code to Fulmen. A nil result means
// unmapped, explicitly or because the code has no mapping row. Mappings are
// directional; check Invertible before reversing one.
func MapBsdToFulmen(bsdCode int) *MappedCode {
	for i := range bsdSysexits.BsdToFulmen {
		if bsdSysexits.BsdToFulmen[i].BsdCode == bsdCode {
			return bsdSysexits.BsdToFulmen[i].Target
		}
	}
	return nil
}

// MapFulmenToBsd maps a Fulmen code to BSD sysexits. A nil result means
// unmapped.
func MapFulmenToBsd(fulmenCode int) *MappedCode {
	for i := range bsdSysexits.FulmenToBsd {
		if bsdSysexits.FulmenToBsd[i].FulmenCode == fulmenCode {
			return bsdSysexits.FulmenToBsd[i].Target
		}
	}
	return nil
}

// ExitProfile is an application exit-code profile.
type ExitProfile string

// Exit profiles.
const (
	ProfileFulmen      ExitProfile = "fulmen"
	ProfileBsdSysexits ExitProfile = "bsd-sysexits"
)

// ParseExitProfile parses a profile id ("fulmen" or "bsd-sysexits"). Any
// other value returns ErrUnknownProfile.
func ParseExitProfile(value string) (ExitProfile, error) {
	switch ExitProfile(value) {
	case ProfileFulmen, ProfileBsdSysexits:
		return ExitProfile(value), nil
	}
	return "", ErrUnknownProfile
}

func (p ExitProfile) nameOf(code int) string {
	switch p {
	case ProfileFulmen:
		if e, err := ExitCodeByCode(code); err == nil {
			return e.Name
		}
	case ProfileBsdSysexits:
		for _, b := range bsdSysexits.Codes {
			if b.Code == code {
				return b.Name
			}
		}
	}
	return ""
}

// ProfileComparison is the result of comparing one numeric code across two
// profiles. Empty names mean the profile assigns no name to the code.
type ProfileComparison struct {
	Equivalent bool
	LeftName   string
	RightName  string
}

// CompareProfileCode compares what a numeric code means in two profiles. A
// shared number is never treated as a shared meaning. Across Fulmen and BSD,
// Equivalent is true only for an exact, invertible mapping to the same number.
// A listed numeric coincidence is not equivalent. An unknown profile returns
// ErrUnknownProfile.
func CompareProfileCode(code int, left, right ExitProfile) (ProfileComparison, error) {
	for _, p := range []ExitProfile{left, right} {
		if _, err := ParseExitProfile(string(p)); err != nil {
			return ProfileComparison{}, err
		}
	}
	c := ProfileComparison{LeftName: left.nameOf(code), RightName: right.nameOf(code)}
	switch {
	case c.LeftName == "" || c.RightName == "":
		c.Equivalent = false
	case left == right:
		c.Equivalent = true
	default:
		found := false
		for _, n := range bsdSysexits.NumericCoincidences {
			if n.Code == code {
				c.Equivalent, found = n.Equivalent, true
				break
			}
		}
		if !found {
			m := MapFulmenToBsd(code)
			c.Equivalent = m != nil && m.Code == code && m.Quality == QualityExact && m.Invertible
		}
	}
	return c, nil
}

// ShellSignalExitCode returns the 128 + N shell presentation code for a signal
// on a Unix platform. It is a presentation convention, not an observation.
// Windows returns ErrUnsupportedPlatformNumbering.
func ShellSignalExitCode(signalID string, p Platform) (int, error) {
	if _, err := ParsePlatform(string(p)); err != nil {
		return 0, err
	}
	s, ok := SignalByID(signalID)
	if !ok {
		return 0, ErrUnknownSignal
	}
	code, ok := s.ShellPresentationExitCodes.Get(p)
	if !ok {
		return 0, ErrUnsupportedPlatformNumbering
	}
	return code, nil
}

// ObservedKind is how a process ended, as observed.
type ObservedKind string

// Observed termination kinds.
const (
	ObservedExited   ObservedKind = "exited"
	ObservedSignaled ObservedKind = "signaled"
)

// ExitInterpretation says what an observed termination does and does not
// establish.
type ExitInterpretation struct {
	// ProvesSignalTermination is true only when the observation itself is a
	// signal termination.
	ProvesSignalTermination bool
	// CandidateShellPresentationSignal is the signal whose 128 + N
	// presentation equals an observed exit code: a candidate under the shell
	// convention, not proof of cause.
	CandidateShellPresentationSignal *Signal
	// TerminatingSignal is the signal that terminated the process, for
	// ObservedSignaled.
	TerminatingSignal *Signal
}

// InterpretObservedExit interprets an observed termination without
// over-claiming. value is the exit code for ObservedExited and the native
// signal number for ObservedSignaled. An unknown platform returns
// ErrUnknownPlatform and an unknown kind returns ErrUnknownObservedKind.
func InterpretObservedExit(kind ObservedKind, value int, p Platform) (ExitInterpretation, error) {
	var r ExitInterpretation
	if _, err := ParsePlatform(string(p)); err != nil {
		return r, err
	}
	switch kind {
	case ObservedExited:
		for i := range signals {
			if c, ok := signals[i].ShellPresentationExitCodes.Get(p); ok && c == value {
				r.CandidateShellPresentationSignal = &signals[i]
				break
			}
		}
	case ObservedSignaled:
		r.ProvesSignalTermination = true
		if s, err := ResolveSignalNumber(p, value); err == nil {
			r.TerminatingSignal = s
		}
	default:
		return r, ErrUnknownObservedKind
	}
	return r, nil
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}

func trimASCIISpace(s string) string {
	start, end := 0, len(s)
	for start < end && isASCIISpace(s[start]) {
		start++
	}
	for end > start && isASCIISpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// globMatchFoldASCII is an ASCII case-insensitive glob with '*' and '?':
// O(len(pattern) * len(text)) backtracking over a single star position.
func globMatchFoldASCII(pattern, text string) bool {
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(text) {
		switch {
		case pi < len(pattern) && (pattern[pi] == '?' || lowerASCII(pattern[pi]) == lowerASCII(text[ti])):
			pi++
			ti++
		case pi < len(pattern) && pattern[pi] == '*':
			star, mark = pi, ti
			pi++
		case star != -1:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
