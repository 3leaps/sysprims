// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build freebsd

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build.
const targetPlatform = catalog.FreeBSD

const (
	// SIGUSR1 is User-defined signal 1 on FreeBSD (30).
	SIGUSR1 = catalog.FreeBSDSIGUSR1
	// SIGUSR2 is User-defined signal 2 on FreeBSD (31).
	SIGUSR2 = catalog.FreeBSDSIGUSR2
)
