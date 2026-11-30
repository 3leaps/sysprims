// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package procobserve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
	"unicode/utf8"

	"github.com/3leaps/sysprims/evidence"
)

const ioregTimeout = 5 * time.Second

func collectPlatformHost(opts HostCollectionOptions, observedAt string) (CollectedHostEvidence, error) {
	ioProbe := probeMacOSIOPlatformUUID()
	bootID := probeMacOSBootID()
	return assembleHostEvidence(
		opts,
		observedAt,
		"macos",
		"macos-host-observer",
		[]struct {
			src     evidence.HostSource
			outcome hostProbeOutcome
		}{
			{src: evidence.HostSourceIOPlatformUUID, outcome: ioProbe},
		},
		bootID,
	)
}

func probeMacOSIOPlatformUUID() hostProbeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), ioregTimeout)
	defer cancel()

	// Strict minimal environment: LC_ALL=C ONLY (no inherited PATH, DYLD_*, or LD_PRELOAD).
	cmd := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = nil
	cmd.Stderr = nil

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return hostProbeOutcome{status: "error", reason: "ioreg-stdout-unavailable"}
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return hostProbeOutcome{status: "not-present", reason: "ioreg-not-found"}
		}
		return hostProbeOutcome{status: "error", reason: "ioreg-spawn-failed"}
	}

	var buf bytes.Buffer
	_, readErr := io.Copy(&buf, io.LimitReader(stdout, int64(MaxIORegStdoutBytes+1)))
	waitErr := cmd.Wait()

	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return hostProbeOutcome{status: "error", reason: "ioreg-timeout"}
	}
	if readErr != nil {
		return hostProbeOutcome{status: "error", reason: "ioreg-read-failed"}
	}
	if buf.Len() > MaxIORegStdoutBytes {
		return hostProbeOutcome{status: "error", reason: "oversize"}
	}
	if waitErr != nil {
		return hostProbeOutcome{status: "error", reason: "ioreg-exit-nonzero"}
	}
	if !utf8.Valid(buf.Bytes()) {
		return hostProbeOutcome{status: "error", reason: "malformed"}
	}

	rawUUID, err := ParseIORegIOPlatformUUID(buf.String())
	if err != nil {
		return hostProbeOutcome{status: "error", reason: err.Error()}
	}
	canonical, err := evidence.ValidateHostSourceValue(evidence.HostSourceIOPlatformUUID, rawUUID, evidence.SourceFileRegular)
	if err != nil {
		code, ok := evidence.RefusalCode(err)
		if !ok {
			code = "malformed"
		}
		return hostProbeOutcome{status: "error", reason: code}
	}
	return hostProbeOutcome{observed: true, rawCanonical: canonical, status: "observed"}
}

func probeMacOSBootID() hostBootIDOutcome {
	uuid, err := readBootSessionUUID()
	if err != nil {
		return hostBootIDOutcome{status: "error", reason: "boot-id-unavailable"}
	}
	return hostBootIDOutcome{observed: true, value: uuid, status: "observed"}
}
