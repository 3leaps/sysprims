// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package procobserve

func collectPlatformHost(opts HostCollectionOptions, observedAt string) (CollectedHostEvidence, error) {
	return CollectLinuxHostFromRoot("/", opts, observedAt)
}
