// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build freebsd

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build.
const targetPlatform = catalog.FreeBSD

const (
	// SIGHUP is the hangup signal number on FreeBSD.
	SIGHUP = catalog.FreeBSDSIGHUP
	// SIGINT is the interrupt (Ctrl+C) signal number on FreeBSD.
	SIGINT = catalog.FreeBSDSIGINT
	// SIGQUIT is the quit signal number on FreeBSD.
	SIGQUIT = catalog.FreeBSDSIGQUIT
	// SIGKILL is the kill (cannot be caught) signal number on FreeBSD.
	SIGKILL = catalog.FreeBSDSIGKILL
	// SIGUSR1 is the user-defined signal 1 signal number on FreeBSD.
	SIGUSR1 = catalog.FreeBSDSIGUSR1
	// SIGUSR2 is the user-defined signal 2 signal number on FreeBSD.
	SIGUSR2 = catalog.FreeBSDSIGUSR2
	// SIGPIPE is the broken pipe signal number on FreeBSD.
	SIGPIPE = catalog.FreeBSDSIGPIPE
	// SIGALRM is the alarm clock signal number on FreeBSD.
	SIGALRM = catalog.FreeBSDSIGALRM
	// SIGTERM is the termination request signal number on FreeBSD.
	SIGTERM = catalog.FreeBSDSIGTERM
)
