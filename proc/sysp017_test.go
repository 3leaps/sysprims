package proc

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/sysprims/syserror"
)

func TestProcessOptionsRejectIncludeEnvWithOmitCmdline(t *testing.T) {
	pid := uint32(os.Getpid()) // #nosec G115 -- current PID > 0
	badOpts := &ProcessOptions{
		IncludeEnv:  true,
		OmitCmdline: true,
	}

	if _, err := GetProcessWithOptions(pid, badOpts); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("GetProcessWithOptions: expected ErrInvalidArgument, got %v", err)
	}
	if _, err := SnapshotWithOptions(badOpts); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("SnapshotWithOptions: expected ErrInvalidArgument, got %v", err)
	}
	if _, err := SnapshotFilteredWithOptions(&ProcessFilter{PIDIn: []uint32{pid}}, badOpts); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("SnapshotFilteredWithOptions: expected ErrInvalidArgument, got %v", err)
	}
	if _, err := Ancestors(pid, 4, badOpts); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("Ancestors: expected ErrInvalidArgument, got %v", err)
	}
	if _, err := DescendantsWithOptions(pid, &DescendantsOptions{Options: badOpts}); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("DescendantsWithOptions: expected ErrInvalidArgument, got %v", err)
	}
}

func TestProcessOptionsOmitCmdlineAndControllingTTYOptIn(t *testing.T) {
	pid := uint32(os.Getpid()) // #nosec G115 -- current PID > 0

	// Default options omit controlling_tty from JSON.
	defInfo, err := GetProcess(pid)
	if err != nil {
		t.Fatalf("GetProcess failed: %v", err)
	}
	if defInfo.ControllingTTY != nil {
		t.Fatalf("expected nil ControllingTTY by default, got %+v", defInfo.ControllingTTY)
	}
	rawDef, err := json.Marshal(defInfo)
	if err != nil {
		t.Fatalf("json.Marshal(defInfo) failed: %v", err)
	}
	if strings.Contains(string(rawDef), `"controlling_tty"`) {
		t.Fatalf("default ProcessInfo JSON must omit controlling_tty, got: %s", string(rawDef))
	}

	// OmitCmdline returns empty cmdline and non-empty name; IncludeControllingTTY populates controlling_tty.
	metaInfo, err := GetProcessWithOptions(pid, &ProcessOptions{
		OmitCmdline:           true,
		IncludeControllingTTY: true,
	})
	if err != nil {
		t.Fatalf("GetProcessWithOptions failed: %v", err)
	}
	if len(metaInfo.Cmdline) != 0 {
		t.Fatalf("expected empty cmdline with OmitCmdline, got %v", metaInfo.Cmdline)
	}
	if metaInfo.Name == "" {
		t.Fatalf("expected non-empty Name with OmitCmdline")
	}
	if metaInfo.ControllingTTY == nil {
		t.Fatalf("expected non-nil ControllingTTY with IncludeControllingTTY")
	}
	if runtime.GOOS == "windows" {
		if metaInfo.ControllingTTY.Status != ControllingTtyUnsupported {
			t.Fatalf("expected unsupported on windows, got %+v", metaInfo.ControllingTTY)
		}
	} else {
		if metaInfo.ControllingTTY.Status != ControllingTtyAttached && metaInfo.ControllingTTY.Status != ControllingTtyDetached {
			t.Fatalf("unexpected controlling_tty status on %s: %+v", runtime.GOOS, metaInfo.ControllingTTY)
		}
	}
}

func TestControllingTTYWireJSON(t *testing.T) {
	dev := "ttys014"
	raw := uint64(268435470)
	cases := []struct {
		name string
		val  ControllingTty
		want string
	}{
		{
			name: "attached_with_device",
			val:  ControllingTty{Status: ControllingTtyAttached, Device: &dev, RawDev: &raw},
			want: `{"status":"attached","device":"ttys014","raw_dev":268435470}`,
		},
		{
			name: "attached_without_device",
			val:  ControllingTty{Status: ControllingTtyAttached, RawDev: &raw},
			want: `{"status":"attached","raw_dev":268435470}`,
		},
		{
			name: "detached",
			val:  ControllingTty{Status: ControllingTtyDetached},
			want: `{"status":"detached"}`,
		},
		{
			name: "unsupported",
			val:  ControllingTty{Status: ControllingTtyUnsupported},
			want: `{"status":"unsupported"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.val)
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}
			if string(b) != tc.want {
				t.Fatalf("got %s, want %s", string(b), tc.want)
			}
		})
	}
}

func TestControllingTTYValidationAndSelf(t *testing.T) {
	if _, err := ControllingTTY(0); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ControllingTTY(0): expected ErrInvalidArgument, got %v", err)
	}
	if _, err := ControllingTTY(MaxSafePID + 1); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ControllingTTY(MaxSafePID+1): expected ErrInvalidArgument, got %v", err)
	}
	if runtime.GOOS != "windows" {
		if _, err := ControllingTTY(999999999); !syserror.IsCode(err, syserror.ErrNotFound) {
			t.Fatalf("ControllingTTY(999999999): expected ErrNotFound, got %v", err)
		}
	}

	pid := uint32(os.Getpid()) // #nosec G115 -- current PID > 0
	tty, err := ControllingTTY(pid)
	if err != nil {
		t.Fatalf("ControllingTTY(self) failed: %v", err)
	}
	switch runtime.GOOS {
	case "windows":
		if tty.Status != ControllingTtyUnsupported {
			t.Fatalf("expected unsupported on windows, got %+v", tty)
		}
	default:
		if tty.Status == ControllingTtyAttached {
			if tty.RawDev == nil || *tty.RawDev == 0 {
				t.Fatalf("attached TTY must carry non-zero RawDev: %+v", tty)
			}
		} else if tty.Status != ControllingTtyDetached {
			t.Fatalf("unexpected status on %s: %+v", runtime.GOOS, tty)
		}
	}
}

func TestProcessCWDValidationSelfAndUnlinked(t *testing.T) {
	if _, err := ProcessCWD(0); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ProcessCWD(0): expected ErrInvalidArgument, got %v", err)
	}
	if _, err := ProcessCWD(MaxSafePID + 1); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ProcessCWD(MaxSafePID+1): expected ErrInvalidArgument, got %v", err)
	}

	pid := uint32(os.Getpid()) // #nosec G115 -- current PID > 0
	got, err := ProcessCWD(pid)
	if err != nil {
		t.Fatalf("ProcessCWD(self) failed: %v", err)
	}
	want, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd failed: %v", err)
	}
	gotReal, _ := filepath.EvalSymlinks(got)
	wantReal, _ := filepath.EvalSymlinks(want)
	if gotReal != wantReal {
		t.Fatalf("ProcessCWD(self) = %q (real %q), want %q (real %q)", got, gotReal, want, wantReal)
	}

	if runtime.GOOS == "windows" {
		if _, err := ProcessCWD(4); !syserror.IsCode(err, syserror.ErrNotSupported) {
			t.Fatalf("ProcessCWD(other) on windows: expected ErrNotSupported, got %v", err)
		}
		return
	}

	if _, err := ProcessCWD(999999999); !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("ProcessCWD(999999999): expected ErrNotFound, got %v", err)
	}

	// Unlinked CWD must return ErrResourceUnavailable.
	tmpDir, err := os.MkdirTemp("", "sysprims-unlinked-cwd-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	cmd := exec.Command("sleep", "30")
	cmd.Dir = tmpDir
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start child in tmpDir: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	childPID := uint32(cmd.Process.Pid) // #nosec G115 -- child PID > 0
	// Confirm live CWD resolves before unlink.
	beforeCwd, err := ProcessCWD(childPID)
	if err != nil {
		t.Fatalf("ProcessCWD(child before unlink) failed: %v", err)
	}
	beforeReal, _ := filepath.EvalSymlinks(beforeCwd)
	tmpReal, _ := filepath.EvalSymlinks(tmpDir)
	if beforeReal != tmpReal {
		t.Fatalf("before unlink CWD = %q, want %q", beforeReal, tmpReal)
	}

	if err := os.Remove(tmpDir); err != nil {
		t.Fatalf("os.Remove(tmpDir) failed: %v", err)
	}

	_, err = ProcessCWD(childPID)
	if !syserror.IsCode(err, syserror.ErrResourceUnavailable) {
		t.Fatalf("ProcessCWD(unlinked dir): expected ErrResourceUnavailable, got %v", err)
	}
}

func TestHostMemoryPressure(t *testing.T) {
	level, err := HostMemoryPressure()
	if runtime.GOOS == "darwin" {
		if err != nil {
			t.Fatalf("HostMemoryPressure on darwin failed: %v", err)
		}
		switch level {
		case HostMemoryPressureNormal, HostMemoryPressureWarn, HostMemoryPressureCritical:
		default:
			t.Fatalf("unexpected HostMemoryPressure level: %q", level)
		}
		return
	}
	if !syserror.IsCode(err, syserror.ErrNotSupported) {
		t.Fatalf("HostMemoryPressure on %s: expected ErrNotSupported, got (%q, %v)", runtime.GOOS, level, err)
	}
}

func TestChildPIDsDirectSortedAndChildless(t *testing.T) {
	if _, err := ChildPIDs(0); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ChildPIDs(0): expected ErrInvalidArgument, got %v", err)
	}
	if _, err := ChildPIDs(MaxSafePID + 1); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("ChildPIDs(MaxSafePID+1): expected ErrInvalidArgument, got %v", err)
	}
	if _, err := ChildPIDs(999999999); !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("ChildPIDs(999999999): expected ErrNotFound, got %v", err)
	}

	if runtime.GOOS == "windows" {
		t.Skip("shell child/grandchild spawn test is Unix-only")
	}

	// Child 1: direct childless sleep.
	c1 := exec.Command("sleep", "30")
	if err := c1.Start(); err != nil {
		t.Fatalf("failed to start c1: %v", err)
	}
	defer func() {
		_ = c1.Process.Kill()
		_, _ = c1.Process.Wait()
	}()

	// Child 2: sh that spawns a grandchild sleep.
	c2 := exec.Command("sh", "-c", "sleep 30 & wait")
	if err := c2.Start(); err != nil {
		t.Fatalf("failed to start c2: %v", err)
	}
	defer func() {
		_ = c2.Process.Kill()
		_, _ = c2.Process.Wait()
	}()

	pid1 := uint32(c1.Process.Pid) // #nosec G115 -- child PID > 0
	pid2 := uint32(c2.Process.Pid) // #nosec G115 -- child PID > 0

	// Wait briefly for c2 to spawn its grandchild.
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
	defer func() {
		if p, err := os.FindProcess(int(grandPID)); err == nil {
			_ = p.Kill()
		}
	}()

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

	// Childless live process returns empty slice, nil error.
	c1Children, err := ChildPIDs(pid1)
	if err != nil {
		t.Fatalf("ChildPIDs(childless) failed: %v", err)
	}
	if len(c1Children) != 0 {
		t.Fatalf("expected 0 children for sleep process, got %v", c1Children)
	}
}
