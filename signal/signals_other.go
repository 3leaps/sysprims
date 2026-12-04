// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !darwin && !freebsd

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build. Windows uses
// the Linux table: these numbers select the console-event /
// TerminateProcess mapping.
const targetPlatform = catalog.Linux

const (
	// SIGUSR1 is User-defined signal 1 on Linux, Windows, and other targets (10).
	SIGUSR1 = catalog.LinuxSIGUSR1
	// SIGUSR2 is User-defined signal 2 on Linux, Windows, and other targets (12).
	SIGUSR2 = catalog.LinuxSIGUSR2
)
