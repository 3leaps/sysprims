// SPDX-License-Identifier: MIT OR Apache-2.0

package signal

import (
	"fmt"

	"github.com/3leaps/sysprims/catalog"
	"github.com/3leaps/sysprims/syserror"
)

// Standard signal constants for the compile target, from the generated
// process catalog (package catalog). SIGUSR1/SIGUSR2 are per-OS (see
// signals_*.go).
const (
	SIGHUP  = catalog.LinuxSIGHUP
	SIGINT  = catalog.LinuxSIGINT
	SIGQUIT = catalog.LinuxSIGQUIT
	SIGKILL = catalog.LinuxSIGKILL
	SIGPIPE = catalog.LinuxSIGPIPE
	SIGALRM = catalog.LinuxSIGALRM
	SIGTERM = catalog.LinuxSIGTERM
)

// ListSignalNames returns the canonical signal names in catalog order (ID
// ascending).
func ListSignalNames() []string {
	sigs := catalog.Signals()
	out := make([]string, len(sigs))
	for i := range sigs {
		out[i] = sigs[i].Name
	}
	return out
}

// ResolveSignalName resolves a signal number for the compile target by
// canonical name ("SIGTERM"), case-insensitive name ("sigterm"), unprefixed
// name ("TERM"), or short ID ("term"). Surrounding ASCII whitespace is
// ignored.
func ResolveSignalName(signalName string) (int, error) {
	s, err := catalog.ResolveSignalName(signalName)
	if err == nil {
		if n, ok := s.Number(targetPlatform); ok {
			return n, nil
		}
	}
	return 0, syserror.InvalidArgument(fmt.Sprintf("unknown signal name: %s", signalName))
}

// MatchSignalNames returns canonical signal names matching a simple glob
// pattern ('*' for any sequence, '?' for single character), in catalog order,
// matching ASCII case-insensitively against the signal name, short ID and
// aliases.
func MatchSignalNames(pattern string) []string {
	return catalog.MatchSignalNames(pattern)
}
