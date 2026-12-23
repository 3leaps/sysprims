// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin && !windows

package proc

import "github.com/3leaps/sysprims/syserror"

func collectLiveHostLoad(_ string) (*HostLoadSnapshot, error) {
	return nil, syserror.NotSupported("host_load", CurrentPlatform())
}
