// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !darwin && !freebsd

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build. Windows uses
// the Linux table: these numbers select the console-event /
// TerminateProcess mapping.
const targetPlatform = catalog.Linux

const (
	// SIGHUP is the hangup signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGHUP = catalog.LinuxSIGHUP
	// SIGINT is the interrupt (Ctrl+C) signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGINT = catalog.LinuxSIGINT
	// SIGQUIT is the quit signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGQUIT = catalog.LinuxSIGQUIT
	// SIGKILL is the kill (cannot be caught) signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGKILL = catalog.LinuxSIGKILL
	// SIGUSR1 is the user-defined signal 1 signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGUSR1 = catalog.LinuxSIGUSR1
	// SIGUSR2 is the user-defined signal 2 signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGUSR2 = catalog.LinuxSIGUSR2
	// SIGPIPE is the broken pipe signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGPIPE = catalog.LinuxSIGPIPE
	// SIGALRM is the alarm clock signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGALRM = catalog.LinuxSIGALRM
	// SIGTERM is the termination request signal number on Linux and Windows (Linux amd64/arm64 numbering).
	SIGTERM = catalog.LinuxSIGTERM
)
