//go:build unix

package proc

import (
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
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

func TestChildPIDsDirectSortedAndChildlessUnix(t *testing.T) {
	// Child 1: direct childless sleep.
	c1 := exec.Command("sleep", "30")
	if err := c1.Start(); err != nil {
		t.Fatalf("failed to start c1: %v", err)
	}
	defer func() {
		_ = c1.Process.Kill()
		_, _ = c1.Process.Wait()
	}()

	// Child 2: sh in its own process group so defer kills both sh and grandchild sleep
	// unconditionally even if discovery assertions fail.
	c2 := exec.Command("sh", "-c", "sleep 30 & wait")
	c2.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c2.Start(); err != nil {
		t.Fatalf("failed to start c2: %v", err)
	}
	defer func() {
		_ = syscall.Kill(-c2.Process.Pid, syscall.SIGKILL)
		_, _ = c2.Process.Wait()
	}()

	pid1 := uint32(c1.Process.Pid) // #nosec G115 -- child PID > 0
	pid2 := uint32(c2.Process.Pid) // #nosec G115 -- child PID > 0

	var grandPID uint32
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gc, err := ChildPIDs(pid2)
		if err == nil && len(gc) > 0 {
			grandPID = gc[0]
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if grandPID == 0 {
		t.Fatalf("expected c2 (%d) to spawn a direct grandchild", pid2)
	}

	selfPID := uint32(os.Getpid()) // #nosec G115 -- current PID > 0
	children, err := ChildPIDs(selfPID)
	if err != nil {
		t.Fatalf("ChildPIDs(self) failed: %v", err)
	}
	if !slices.IsSorted(children) {
		t.Fatalf("ChildPIDs must return sorted slice, got %v", children)
	}
	if !slices.Contains(children, pid1) || !slices.Contains(children, pid2) {
		t.Fatalf("ChildPIDs(self) = %v, expected to contain %d and %d", children, pid1, pid2)
	}
	if slices.Contains(children, grandPID) {
		t.Fatalf("ChildPIDs(self) must not include grandchild %d, got %v", grandPID, children)
	}
	if slices.Contains(children, selfPID) {
		t.Fatalf("ChildPIDs(self) must not include self %d, got %v", selfPID, children)
	}

	c1Children, err := ChildPIDs(pid1)
	if err != nil {
		t.Fatalf("ChildPIDs(childless) failed: %v", err)
	}
	if len(c1Children) != 0 {
		t.Fatalf("expected 0 children for sleep process, got %v", c1Children)
	}
}
