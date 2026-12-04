// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build.
const targetPlatform = catalog.Darwin

const (
	// SIGHUP is the hangup signal number on macOS.
	SIGHUP = catalog.DarwinSIGHUP
	// SIGINT is the interrupt (Ctrl+C) signal number on macOS.
	SIGINT = catalog.DarwinSIGINT
	// SIGQUIT is the quit signal number on macOS.
	SIGQUIT = catalog.DarwinSIGQUIT
	// SIGKILL is the kill (cannot be caught) signal number on macOS.
	SIGKILL = catalog.DarwinSIGKILL
	// SIGUSR1 is the user-defined signal 1 signal number on macOS.
	SIGUSR1 = catalog.DarwinSIGUSR1
	// SIGUSR2 is the user-defined signal 2 signal number on macOS.
	SIGUSR2 = catalog.DarwinSIGUSR2
	// SIGPIPE is the broken pipe signal number on macOS.
	SIGPIPE = catalog.DarwinSIGPIPE
	// SIGALRM is the alarm clock signal number on macOS.
	SIGALRM = catalog.DarwinSIGALRM
	// SIGTERM is the termination request signal number on macOS.
	SIGTERM = catalog.DarwinSIGTERM
)
