// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build darwin

package procobserve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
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
	deadline := time.Now().Add(ioregTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()

	// Strict minimal environment: LC_ALL=C ONLY (no inherited PATH, DYLD_*, or LD_PRELOAD).
	// Own process group so timeout/oversize cleanup terminates any descendant holding stdout.
	cmd := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = nil
	cmd.Stderr = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return hostProbeOutcome{status: "error", reason: "ioreg-stdout-unavailable"}
	}
	if err := cmd.Start(); err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, exec.ErrNotFound):
			return hostProbeOutcome{status: "not-present", reason: "ioreg-not-found"}
		case errors.Is(err, os.ErrPermission):
			return hostProbeOutcome{status: "inaccessible", reason: "ioreg-permission-denied"}
		default:
			return hostProbeOutcome{status: "error", reason: "ioreg-spawn-failed"}
		}
	}

	pid := cmd.Process.Pid
	// Serialized cleanup: child is never reaped concurrently, so pid/pgid cannot
	// be reused before syscall.Kill(-pid, SIGKILL) completes.
	killGroupAndReap := func() {
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		_ = stdout.Close()
		var ws syscall.WaitStatus
		for {
			_, wErr := syscall.Wait4(pid, &ws, 0, nil)
			if errors.Is(wErr, syscall.EINTR) {
				continue
			}
			break
		}
		_ = cmd.Process.Release()
	}

	type readRes struct {
		data []byte
		err  error
	}
	readCh := make(chan readRes, 1)
	go func() {
		var buf bytes.Buffer
		_, rErr := io.Copy(&buf, io.LimitReader(stdout, int64(MaxIORegStdoutBytes+1)))
		readCh <- readRes{data: buf.Bytes(), err: rErr}
	}()

	var rawBytes []byte
	select {
	case <-ctx.Done():
		killGroupAndReap()
		return hostProbeOutcome{status: "error", reason: "ioreg-timeout"}
	case res := <-readCh:
		if len(res.data) > MaxIORegStdoutBytes {
			killGroupAndReap()
			return hostProbeOutcome{status: "error", reason: "oversize"}
		}
		if res.err != nil {
			killGroupAndReap()
			return hostProbeOutcome{status: "error", reason: "ioreg-read-failed"}
		}
		rawBytes = res.data
	}
	_ = stdout.Close()

	// Poll Wait4(WNOHANG) on the owning goroutine so the child stays unreaped
	// until either it exits cleanly or we kill its process group on deadline.
	var ws syscall.WaitStatus
	for {
		wpid, wErr := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		if errors.Is(wErr, syscall.EINTR) {
			continue
		}
		if wErr != nil {
			killGroupAndReap()
			return hostProbeOutcome{status: "error", reason: "ioreg-wait-failed"}
		}
		if wpid == pid {
			_ = cmd.Process.Release()
			break
		}
		if time.Now().After(deadline) {
			killGroupAndReap()
			return hostProbeOutcome{status: "error", reason: "ioreg-timeout"}
		}
		time.Sleep(10 * time.Millisecond)
	}

	if !ws.Exited() || ws.ExitStatus() != 0 {
		return hostProbeOutcome{status: "error", reason: "ioreg-exit-nonzero"}
	}

	if !utf8.Valid(rawBytes) {
		return hostProbeOutcome{status: "error", reason: "malformed"}
	}

	rawUUID, err := ParseIORegIOPlatformUUID(string(rawBytes))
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
		var refusal *CollectorRefusal
		if errors.As(err, &refusal) && refusal.Code != "" {
			return hostBootIDOutcome{status: "error", reason: refusal.Code}
		}
		return hostBootIDOutcome{status: "error", reason: "boot-id-unavailable"}
	}
	return hostBootIDOutcome{observed: true, value: uuid, status: "observed"}
}
