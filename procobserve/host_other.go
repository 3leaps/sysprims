// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build !linux && !darwin

package procobserve

import "github.com/3leaps/sysprims/evidence"

func readBoundedRegularFileStrictAncestors(_ string, _ []string, _ string, _ int) fileReadOutcome {
	return fileReadOutcome{kind: "error", err: "unsupported-platform"}
}

func readBoundedRegularFileConfinedDir(_, _, _ string, _ int) fileReadOutcome {
	return fileReadOutcome{kind: "error", err: "unsupported-platform"}
}

func collectPlatformHost(opts HostCollectionOptions, observedAt string) (CollectedHostEvidence, error) {
	const reason = "windows-collector-not-qualified"
	return assembleHostEvidence(
		opts,
		observedAt,
		"windows",
		"windows-host-observer",
		[]struct {
			src     evidence.HostSource
			outcome hostProbeOutcome
		}{
			{src: evidence.HostSourceSMBIOSUUID, outcome: hostProbeOutcome{status: "unsupported", reason: reason}},
			{src: evidence.HostSourceMachineGUID, outcome: hostProbeOutcome{status: "unsupported", reason: reason}},
		},
		hostBootIDOutcome{status: "unsupported", reason: reason},
	)
}
