// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package signal

import "github.com/3leaps/sysprims/catalog"

// targetPlatform selects the catalog numbering for this build.
const targetPlatform = catalog.Darwin

const (
	// SIGUSR1 is User-defined signal 1 on macOS/Darwin (30).
	SIGUSR1 = catalog.DarwinSIGUSR1
	// SIGUSR2 is User-defined signal 2 on macOS/Darwin (31).
	SIGUSR2 = catalog.DarwinSIGUSR2
)
