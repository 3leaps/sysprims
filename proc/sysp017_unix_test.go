//go:build unix

package proc

import (
	"os/exec"
	"syscall"
	"testing"
)

func TestControllingTTYDetachedChildUnix(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start detached child: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	childPID := uint32(cmd.Process.Pid) // #nosec G115 -- child PID > 0
	tty, err := ControllingTTY(childPID)
	if err != nil {
		t.Fatalf("ControllingTTY(detached child) failed: %v", err)
	}
	if tty.Status != ControllingTtyDetached {
		t.Fatalf("expected ControllingTtyDetached for setsid child, got %+v", tty)
	}
	if tty.Device != nil || tty.RawDev != nil {
		t.Fatalf("detached TTY must omit Device and RawDev, got %+v", tty)
	}
}
