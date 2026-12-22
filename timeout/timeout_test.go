// SPDX-License-Identifier: MIT OR Apache-2.0

package timeout_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/3leaps/sysprims/signal"
	"github.com/3leaps/sysprims/syserror"
	"github.com/3leaps/sysprims/timeout"
)

func uint64Ptr(v uint64) *uint64 { return &v }
func int32Ptr(v int32) *int32    { return &v }

func fastExitArgv() []string {
	if runtime.GOOS == "windows" {
		return []string{"cmd.exe", "/C", "exit", "0"}
	}
	return []string{"true"}
}

func longSleepArgv() []string {
	if runtime.GOOS == "windows" {
		return []string{"ping.exe", "-n", "30", "127.0.0.1"}
	}
	return []string{"sleep", "30"}
}

func spawnTrue(t *testing.T) *timeout.ContainedProcess {
	t.Helper()
	handle, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv:           fastExitArgv(),
		GraceTimeoutMS: uint64Ptr(50),
		KillTimeoutMS:  uint64Ptr(200),
	})
	if err != nil {
		t.Fatalf("SpawnContained(true): %v", err)
	}
	return handle
}

func spawnSleep(t *testing.T) *timeout.ContainedProcess {
	t.Helper()
	handle, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv:           longSleepArgv(),
		GraceTimeoutMS: uint64Ptr(50),
		KillTimeoutMS:  uint64Ptr(500),
	})
	if err != nil {
		t.Fatalf("SpawnContained(sleep): %v", err)
	}
	return handle
}

func TestDefaultTimeoutConfig(t *testing.T) {
	cfg := timeout.DefaultTimeoutConfig()
	if cfg.Signal != signal.SIGTERM {
		t.Errorf("Expected Signal=SIGTERM, got %d", cfg.Signal)
	}
	if cfg.KillAfter != 10*time.Second {
		t.Errorf("Expected KillAfter=10s, got %v", cfg.KillAfter)
	}
	if cfg.Grouping != timeout.GroupByDefault {
		t.Errorf("Expected Grouping=GroupByDefault, got %d", cfg.Grouping)
	}
	if cfg.PreserveStatus {
		t.Error("Expected PreserveStatus=false")
	}
}

func TestRunWithTimeoutCompletes(t *testing.T) {
	var cmd string
	var args []string
	if runtime.GOOS == "windows" {
		cmd = "cmd"
		args = []string{"/c", "echo hello"}
	} else {
		cmd = "echo"
		args = []string{"hello"}
	}

	result, err := timeout.RunWithTimeout(cmd, args, 5*time.Second, timeout.DefaultTimeoutConfig())
	if err != nil {
		t.Fatalf("RunWithTimeout failed: %v", err)
	}
	if !result.Completed() {
		t.Error("Expected command to complete")
	}
	if result.TimedOut() {
		t.Error("Command should not have timed out")
	}
	if result.ExitCode == nil || *result.ExitCode != 0 {
		t.Fatalf("Expected exit code 0, got %+v", result.ExitCode)
	}
	if result.SchemaID != timeout.TimeoutResultSchemaID {
		t.Fatalf("SchemaID = %q, want %q", result.SchemaID, timeout.TimeoutResultSchemaID)
	}
}

func TestRunWithTimeoutBoundedPipesAndTruncation(t *testing.T) {
	var cmd string
	var args []string
	if runtime.GOOS == "windows" {
		cmd = "cmd"
		args = []string{"/c", "echo stdout-payload-1234567890 & echo stderr-payload-1234567890 1>&2"}
	} else {
		cmd = "sh"
		args = []string{"-c", "printf 'stdout-payload-1234567890'; printf 'stderr-payload-1234567890' >&2"}
	}

	cfg := timeout.DefaultTimeoutConfig()
	cfg.MaxStdoutBytes = 14
	cfg.MaxStderrBytes = 64

	res, err := timeout.RunWithTimeout(cmd, args, 5*time.Second, cfg)
	if err != nil {
		t.Fatalf("RunWithTimeout with pipes failed: %v", err)
	}
	if !res.Completed() {
		t.Fatalf("Expected completed status, got %q", res.Status)
	}
	if !res.StdoutTruncated {
		t.Error("Expected StdoutTruncated=true")
	}
	if len(res.Stdout) != 14 {
		t.Errorf("len(Stdout) = %d, want 14", len(res.Stdout))
	}
	if !strings.HasPrefix(string(res.Stdout), "stdout-payload") {
		t.Errorf("Stdout = %q, expected prefix stdout-payload", string(res.Stdout))
	}
	if res.StderrTruncated {
		t.Error("Expected StderrTruncated=false")
	}
	if !strings.Contains(string(res.Stderr), "stderr-payload") {
		t.Errorf("Stderr = %q, expected stderr-payload", string(res.Stderr))
	}
}

func TestRunWithTimeoutTimesOut(t *testing.T) {
	var cmd string
	var args []string
	if runtime.GOOS == "windows" {
		cmd = "cmd"
		args = []string{"/c", "ping -n 10 127.0.0.1"}
	} else {
		cmd = "sleep"
		args = []string{"10"}
	}

	cfg := timeout.DefaultTimeoutConfig()
	cfg.KillAfter = 100 * time.Millisecond

	res, err := timeout.RunWithTimeout(cmd, args, 200*time.Millisecond, cfg)
	if err != nil {
		t.Fatalf("RunWithTimeout failed: %v", err)
	}
	if !res.TimedOut() || res.Completed() {
		t.Fatalf("Expected timed_out result, got %+v", res)
	}
	if res.SignalSent == nil || *res.SignalSent != signal.SIGTERM {
		t.Fatalf("SignalSent = %+v, want SIGTERM", res.SignalSent)
	}
	if runtime.GOOS != "windows" {
		if res.TreeKillReliability == nil || *res.TreeKillReliability != timeout.ReliabilityGuaranteed {
			t.Fatalf("TreeKillReliability = %+v, want guaranteed", res.TreeKillReliability)
		}
	}
}

func TestRunWithTimeoutContextCancellation(t *testing.T) {
	var cmd string
	var args []string
	if runtime.GOOS == "windows" {
		cmd = "cmd"
		args = []string{"/c", "ping -n 10 127.0.0.1"}
	} else {
		cmd = "sleep"
		args = []string{"10"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	cfg := timeout.DefaultTimeoutConfig()
	cfg.KillAfter = 50 * time.Millisecond

	res, err := timeout.RunWithTimeoutContext(ctx, cmd, args, 10*time.Second, cfg)
	if err != nil {
		t.Fatalf("RunWithTimeoutContext failed: %v", err)
	}
	if !res.TimedOut() {
		t.Fatalf("Expected context deadline to trigger timed_out, got %+v", res)
	}
}

func TestRunWithTimeoutNotFound(t *testing.T) {
	_, err := timeout.RunWithTimeout(
		"/nonexistent/command/that/does/not/exist",
		nil,
		time.Second,
		timeout.DefaultTimeoutConfig(),
	)
	if err == nil {
		t.Fatal("Expected error for nonexistent command")
	}
	if !syserror.IsCode(err, syserror.ErrNotFound) && !syserror.IsCode(err, syserror.ErrSpawnFailed) {
		t.Fatalf("Expected ErrNotFound or ErrSpawnFailed, got %v", err)
	}
}

func TestTerminateTreeValidationAndExecution(t *testing.T) {
	if _, err := timeout.TerminateTree(0, nil); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("TerminateTree(0) = %v, want ErrInvalidArgument", err)
	}
	if _, err := timeout.TerminateTree(timeout.MaxSafePID+1, nil); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("TerminateTree(MaxSafePID+1) = %v, want ErrInvalidArgument", err)
	}
	if _, err := timeout.TerminateTree(1, &timeout.TerminateTreeConfig{
		SchemaID: "https://schemas.3leaps.dev/sysprims/process/v9.9.9/terminate-tree-config.schema.json",
	}); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("bad schema_id = %v, want ErrInvalidArgument", err)
	}
	if _, err := timeout.TerminateTree(1, &timeout.TerminateTreeConfig{
		Signal: int32Ptr(0),
	}); !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("signal 0 = %v, want ErrInvalidArgument", err)
	}

	if runtime.GOOS != "windows" {
		cmd := exec.Command("sleep", "30")
		if err := cmd.Start(); err != nil {
			t.Fatalf("spawn sleep: %v", err)
		}
		pid := uint32(cmd.Process.Pid) // #nosec G115 -- test process PID
		go func() {
			_ = cmd.Wait()
		}()

		res, err := timeout.TerminateTree(pid, &timeout.TerminateTreeConfig{
			GraceTimeoutMS: uint64Ptr(100),
			KillTimeoutMS:  uint64Ptr(500),
		})
		if err != nil {
			t.Fatalf("TerminateTree(%d): %v", pid, err)
		}
		if !res.Exited || res.TimedOut {
			t.Fatalf("TerminateTree result = %+v, want Exited=true TimedOut=false", res)
		}
		if res.TreeKillReliability != timeout.ReliabilityBestEffort {
			t.Fatalf("TreeKillReliability = %q, want best_effort", res.TreeKillReliability)
		}
	}
}

func TestSpawnContainedRejectsEmptyArgvAndSignalZero(t *testing.T) {
	_, err := timeout.SpawnContained(timeout.SpawnContainedConfig{})
	if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("empty argv should fail with ErrInvalidArgument, got %v", err)
	}
	zero := int32(0)
	_, err = timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv:   []string{"true"},
		Signal: &zero,
	})
	if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("signal 0 should fail with ErrInvalidArgument, got %v", err)
	}
}

func TestSpawnContainedInvalidForeignTokensFailClosed(t *testing.T) {
	handle := spawnTrue(t)
	if err := handle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("language dispose-twice must be a no-op: %v", err)
	}
	if _, err := handle.Identity(); err == nil {
		t.Fatal("closed handle identity must fail closed")
	}
}

func TestSpawnContainedHappyPathAndStaleReuse(t *testing.T) {
	first := spawnTrue(t)
	snap, err := first.Wait(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if snap.LeaderStatus != "completed" {
		t.Fatalf("leader_status=%q", snap.LeaderStatus)
	}
	if snap.TreeKillReliability != "guaranteed" {
		t.Fatalf("reliability=%q", snap.TreeKillReliability)
	}
	wantBoundary := timeout.BoundaryCooperativeGroup
	if runtime.GOOS == "windows" {
		wantBoundary = timeout.BoundaryKernelEnforcedJob
	}
	if snap.BoundaryStrength != wantBoundary {
		t.Fatalf("boundary=%q, want %q", snap.BoundaryStrength, wantBoundary)
	}
	if snap.Completion == nil || (snap.Completion.Status != "empty" && snap.Completion.Status != "unknown") {
		t.Fatalf("completion=%+v", snap.Completion)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second := spawnTrue(t)
	if _, err := first.Poll(); err == nil {
		t.Fatal("stale token after slot reuse must fail closed")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSpawnContainedTerminateKeepsSpawnReliability(t *testing.T) {
	handle := spawnSleep(t)
	defer func() { _ = handle.Close() }()
	before, err := handle.Identity()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := handle.Terminate()
	if err != nil {
		t.Fatal(err)
	}
	if snap.LeaderStatus != "terminated" {
		t.Fatalf("leader_status=%q", snap.LeaderStatus)
	}
	if snap.TreeKillReliability != before.TreeKillReliability {
		t.Fatalf("reliability mutated after terminate")
	}
	again, err := handle.Terminate()
	if err != nil {
		t.Fatal(err)
	}
	if again.HandleState != "inert" {
		t.Fatalf("second terminate should be inert, got %q", again.HandleState)
	}
}

func TestSpawnContainedCloseRacesWaitAndTerminate(t *testing.T) {
	handle := spawnSleep(t)
	var wg sync.WaitGroup
	var closeErr, waitErr, termErr error
	var waited, terminated *timeout.ContainmentSnapshot
	wg.Add(3)
	go func() {
		defer wg.Done()
		waited, waitErr = handle.Wait(2 * time.Second)
	}()
	go func() {
		defer wg.Done()
		terminated, termErr = handle.Terminate()
	}()
	go func() {
		defer wg.Done()
		time.Sleep(20 * time.Millisecond)
		closeErr = handle.Close()
	}()
	wg.Wait()
	for name, result := range map[string]struct {
		snapshot *timeout.ContainmentSnapshot
		err      error
	}{
		"wait": {waited, waitErr}, "terminate": {terminated, termErr},
	} {
		if result.err != nil {
			if !syserror.IsCode(result.err, syserror.ErrInvalidArgument) {
				t.Fatalf("%s unexpected error: %v", name, result.err)
			}
		} else if result.snapshot == nil || result.snapshot.HandleState != "inert" || result.snapshot.LeaderStatus != "terminated" {
			t.Fatalf("%s unexpected successful outcome: %+v", name, result.snapshot)
		}
	}
	if waited != nil && terminated != nil && waited.LeaderStatus != terminated.LeaderStatus {
		t.Fatal("racing methods returned different terminal outcomes")
	}

	if closeErr != nil {
		if _, err := handle.Identity(); err != nil {
			t.Fatalf("failed close must preserve owner (wait=%v terminate=%v identity=%v)", waitErr, termErr, err)
		}
		if err := handle.Close(); err != nil {
			t.Fatalf("retry close after failure: %v", err)
		}
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("final close: %v", err)
	}
	if _, err := handle.Identity(); err == nil {
		t.Fatal("closed handle identity must fail")
	}
}

func TestSpawnContainedWaitRejectsNegativeAndKeepsSubMillisecondFinite(t *testing.T) {
	handle := spawnSleep(t)
	defer func() { _ = handle.Close() }()
	if _, err := handle.Wait(-time.Second); err == nil {
		t.Fatal("negative wait must fail")
	}
	started := time.Now()
	if _, err := handle.Wait(500 * time.Microsecond); err != nil {
		t.Fatalf("positive sub-ms wait must stay finite: %v", err)
	}
	if time.Since(started) > 3*time.Second {
		t.Fatal("positive sub-ms wait was treated as infinite")
	}
	if _, err := handle.Terminate(); err != nil {
		t.Fatalf("terminate after sub-ms wait: %v", err)
	}
}

func TestSpawnContainedCloseFailureRestoresToken(t *testing.T) {
	handle := spawnSleep(t)
	timeout.SetNativeCloseForTest(func(uint64) error {
		return syserror.InvalidArgument("forced close failure")
	})
	err := handle.Close()
	timeout.SetNativeCloseForTest(nil)
	if err == nil {
		t.Fatal("forced native close failure must surface")
	}
	if _, idErr := handle.Identity(); idErr != nil {
		_ = handle.Close()
		t.Fatalf("failed close must keep the token usable: %v", idErr)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("retry close: %v", err)
	}
}

func TestSpawnContainedInvalidHighSignalDoesNotSpawn(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	sig := int32(99)
	_, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv:   []string{"touch", marker},
		Signal: &sig,
	})
	if err == nil {
		t.Fatal("signal 99 must fail before spawn")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("invalid high signal must not start argv")
	}
}

func TestContainedNativeExecutionDeadline(t *testing.T) {
	for _, test := range []struct {
		name   string
		argv   []string
		status string
	}{
		{"running", longSleepArgv(), "timed_out"},
		{"fast", fastExitArgv(), "completed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
				Argv:               test.argv,
				ExecutionTimeoutMS: uint64Ptr(200),
				GraceTimeoutMS:     uint64Ptr(20),
				KillTimeoutMS:      uint64Ptr(200),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = h.Close() }()
			time.Sleep(450 * time.Millisecond)
			observed, err := h.Identity()
			deadline := time.Now().Add(3 * time.Second)
			for err == nil && observed.HandleState != "inert" && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
				observed, err = h.Identity()
			}
			if err != nil || observed.HandleState != "inert" {
				t.Fatalf("native monitor did not finalize: %+v %v", observed, err)
			}
			result, err := h.Wait(time.Second)
			if err != nil || result.LeaderStatus != test.status {
				t.Fatalf("delayed wait: %+v %v", result, err)
			}
			if test.status == "completed" && (result.TimedOut == nil || *result.TimedOut) {
				t.Fatal("natural completion reported cleanup timeout")
			}
		})
	}
}

func TestContainedFinalizerAfterExplicitCloseDoesNotCloseAgain(t *testing.T) {
	h := spawnTrue(t)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	calls := 0
	timeout.SetNativeCloseForTest(func(uint64) error { calls++; return nil })
	defer timeout.SetNativeCloseForTest(nil)
	timeout.RunContainedFinalizerForTest(h)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("native close called %d times after disposal", calls)
	}
}

//go:noinline
func callWithLastReference(t *testing.T, method string, finalized *atomic.Bool) error {
	h := spawnSleep(t)
	timeout.ObserveFinalizerForTest(h, func() { finalized.Store(true) })
	var err error
	switch method {
	case "identity":
		_, err = h.Identity()
	case "poll":
		_, err = h.Poll()
	case "wait":
		_, err = h.Wait(time.Millisecond)
	case "terminate":
		_, err = h.Terminate()
	}
	return err
}

func TestContainedMethodsKeepReceiverAlive(t *testing.T) {
	for _, method := range []string{"identity", "poll", "wait", "terminate"} {
		t.Run(method, func(t *testing.T) {
			var finalized atomic.Bool
			var premature bool
			timeout.SetSnapshotHookForTest(func() {
				for i := 0; i < 5; i++ {
					runtime.GC()
					time.Sleep(10 * time.Millisecond)
				}
				premature = finalized.Load()
			})
			err := callWithLastReference(t, method, &finalized)
			timeout.SetSnapshotHookForTest(nil)
			deadline := time.Now().Add(3 * time.Second)
			for !finalized.Load() && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(10 * time.Millisecond)
			}
			if premature {
				t.Fatal("receiver finalized during native method")
			}
			if err != nil {
				t.Fatal(err)
			}
			if !finalized.Load() {
				t.Fatal("fixture did not become collectible after method")
			}
		})
	}
}

func TestTimeoutConformanceVectors(t *testing.T) {
	cmd := exec.Command("go", "run", "./internal/difftool")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("timeout difftool failed: %v\n%s", err, string(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 25 {
		t.Fatalf("expected 25 NDJSON lines, got %d:\n%s", len(lines), string(out))
	}
}

func TestMergeEnvCaseSensitivityAndEmpty(t *testing.T) {
	// buildCmdEnv must return nil only when EnvClear is false and overrides are empty.
	if got := timeout.BuildCmdEnvForTest(false, nil); got != nil {
		t.Fatalf("BuildCmdEnv(false, nil) = %#v, want nil", got)
	}
	clearedEmpty := timeout.BuildCmdEnvForTest(true, nil)
	if clearedEmpty == nil || len(clearedEmpty) != 0 {
		t.Fatalf("BuildCmdEnv(true, nil) = %#v, want non-nil empty slice", clearedEmpty)
	}

	// Case-sensitive (Unix) keeps distinct spellings.
	unixMerged := timeout.MergeEnvWithCaseForTest(
		[]string{"Path=/old", "KEEP=1"},
		map[string]string{"PATH": "/new"},
		false,
	)
	wantUnix := []string{"KEEP=1", "PATH=/new", "Path=/old"}
	if !slices.Equal(unixMerged, wantUnix) {
		t.Fatalf("unix merge = %v, want %v", unixMerged, wantUnix)
	}

	// Case-insensitive (Windows) replaces Path with PATH and preserves drive entries (=C:=...).
	winMerged := timeout.MergeEnvWithCaseForTest(
		[]string{"=C:=C:\\work", "Path=C:\\old", "KEEP=1"},
		map[string]string{"PATH": "C:\\new"},
		true,
	)
	wantWin := []string{"=C:=C:\\work", "KEEP=1", "PATH=C:\\new"}
	if !slices.Equal(winMerged, wantWin) {
		t.Fatalf("windows merge = %v, want %v", winMerged, wantWin)
	}

	// Conflicting override spellings under case-insensitive folding must be deterministic.
	for i := 0; i < 25; i++ {
		got := timeout.MergeEnvWithCaseForTest(
			[]string{"Path=C:\\base"},
			map[string]string{"PATH": "C:\\upper", "path": "C:\\lower"},
			true,
		)
		want := []string{"path=C:\\lower"}
		if !slices.Equal(got, want) {
			t.Fatalf("iter %d: got %v, want %v", i, got, want)
		}
	}
}

func TestRunWithTimeoutEnvValidation(t *testing.T) {
	badEnvs := []map[string]string{
		{"": "val"},
		{"A=B": "val"},
		{"BAD\x00KEY": "val"},
		{"KEY": "bad\x00val"},
	}
	argv := fastExitArgv()
	for _, env := range badEnvs {
		cfg := timeout.DefaultTimeoutConfig()
		cfg.Env = env
		_, err := timeout.RunWithTimeout(argv[0], argv[1:], 2*time.Second, cfg)
		if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
			t.Fatalf("env %v: expected ErrInvalidArgument, got %v", env, err)
		}
	}
}

func resolveExplicitShell(t *testing.T) (string, []string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		if comspec := os.Getenv("COMSPEC"); comspec != "" {
			return comspec, []string{"/C", "set"}
		}
		return filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), []string{"/C", "set"}
	}
	return "/bin/sh", []string{"-c", "env"}
}

func TestRunWithTimeoutEnvClear(t *testing.T) {
	const sentinelKey = "SYSPRIMS_TEST_PARENT_SENTINEL"
	const sentinelVal = "inherited_parent_value"
	t.Setenv(sentinelKey, sentinelVal)

	shell, args := resolveExplicitShell(t)

	// 1. Default (EnvClear=false): inherits parent sentinel.
	cfgInherit := timeout.DefaultTimeoutConfig()
	cfgInherit.MaxStdoutBytes = 65536
	resInherit, err := timeout.RunWithTimeout(shell, args, 5*time.Second, cfgInherit)
	if err != nil || !resInherit.Completed() {
		t.Fatalf("inherit run failed: res=%+v err=%v", resInherit, err)
	}
	if !strings.Contains(string(resInherit.Stdout), sentinelKey+"="+sentinelVal) {
		t.Fatalf("expected parent sentinel in inherited env, got:\n%s", string(resInherit.Stdout))
	}

	// 2. EnvClear=true with explicit Env: sentinel absent, explicit key present.
	cfgExplicit := timeout.DefaultTimeoutConfig()
	cfgExplicit.EnvClear = true
	cfgExplicit.Env = map[string]string{"SYSPRIMS_EXPLICIT_ONLY": "exact_value"}
	cfgExplicit.MaxStdoutBytes = 65536
	resExplicit, err := timeout.RunWithTimeout(shell, args, 5*time.Second, cfgExplicit)
	if err != nil || !resExplicit.Completed() {
		t.Fatalf("env-clear explicit run failed: res=%+v err=%v", resExplicit, err)
	}
	outExplicit := string(resExplicit.Stdout)
	if strings.Contains(outExplicit, sentinelKey) {
		t.Fatalf("parent sentinel leaked with EnvClear=true:\n%s", outExplicit)
	}
	if !strings.Contains(outExplicit, "SYSPRIMS_EXPLICIT_ONLY=exact_value") {
		t.Fatalf("expected explicit var in cleared env, got:\n%s", outExplicit)
	}

	// 3. EnvClear=true with nil Env: must pass non-nil empty slice so parent sentinel is stripped.
	cfgEmpty := timeout.DefaultTimeoutConfig()
	cfgEmpty.EnvClear = true
	cfgEmpty.MaxStdoutBytes = 65536
	resEmpty, err := timeout.RunWithTimeout(shell, args, 5*time.Second, cfgEmpty)
	if err != nil || !resEmpty.Completed() {
		t.Fatalf("env-clear empty run failed: res=%+v err=%v", resEmpty, err)
	}
	if strings.Contains(string(resEmpty.Stdout), sentinelKey) {
		t.Fatalf("parent sentinel leaked with EnvClear=true and nil Env:\n%s", string(resEmpty.Stdout))
	}

	// 4. EnvClear=true with explicit empty map: must also strip parent sentinel.
	cfgExplicitEmpty := timeout.DefaultTimeoutConfig()
	cfgExplicitEmpty.EnvClear = true
	cfgExplicitEmpty.Env = map[string]string{}
	cfgExplicitEmpty.MaxStdoutBytes = 65536
	resExplicitEmpty, err := timeout.RunWithTimeout(shell, args, 5*time.Second, cfgExplicitEmpty)
	if err != nil || !resExplicitEmpty.Completed() {
		t.Fatalf("env-clear explicit empty map run failed: res=%+v err=%v", resExplicitEmpty, err)
	}
	if strings.Contains(string(resExplicitEmpty.Stdout), sentinelKey) {
		t.Fatalf("parent sentinel leaked with EnvClear=true and explicit empty map:\n%s", string(resExplicitEmpty.Stdout))
	}
}

func TestSpawnContainedEnvClear(t *testing.T) {
	const sentinelKey = "SYSPRIMS_SPAWN_SENTINEL"
	t.Setenv(sentinelKey, "should_not_leak")

	dir := t.TempDir()
	outFile := filepath.Join(dir, "env.txt")

	var argv []string
	var cwd *string
	if runtime.GOOS == "windows" {
		comspec := os.Getenv("COMSPEC")
		if comspec == "" {
			comspec = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
		}
		// Keep the /C argument free of spaces and quotes so MSVCRT quoting
		// passes "set>env.txt" verbatim to cmd.exe in Cwd.
		cwd = &dir
		argv = []string{comspec, "/C", "set>env.txt"}
	} else {
		argv = []string{"/bin/sh", "-c", "env > \"$1\"", "sh", outFile}
	}

	cfg := timeout.SpawnContainedConfig{
		Argv:     argv,
		Cwd:      cwd,
		EnvClear: true,
		Env:      map[string]string{"SYSPRIMS_SPAWN_EXPLICIT": "present"},
	}
	// Verify EnvClear is excluded from schema-bound JSON serialization.
	rawJSON, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal SpawnContainedConfig: %v", err)
	}
	var cfgMap map[string]any
	if err := json.Unmarshal(rawJSON, &cfgMap); err != nil {
		t.Fatalf("unmarshal SpawnContainedConfig JSON: %v", err)
	}
	if _, hasLower := cfgMap["env_clear"]; hasLower {
		t.Fatalf("SpawnContainedConfig JSON must exclude env_clear, got %s", string(rawJSON))
	}
	if _, hasUpper := cfgMap["EnvClear"]; hasUpper {
		t.Fatalf("SpawnContainedConfig JSON must exclude EnvClear, got %s", string(rawJSON))
	}

	h, err := timeout.SpawnContained(cfg)
	if err != nil {
		t.Fatalf("SpawnContained(EnvClear) failed: %v", err)
	}
	defer func() { _ = h.Close() }()

	snap, err := h.Wait(5 * time.Second)
	if err != nil || snap.LeaderStatus != "completed" {
		t.Fatalf("wait failed: snap=%+v err=%v", snap, err)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read child env output: %v", err)
	}
	text := string(data)
	if strings.Contains(text, sentinelKey) {
		t.Fatalf("parent sentinel leaked into SpawnContained with EnvClear=true:\n%s", text)
	}
	if !strings.Contains(text, "SYSPRIMS_SPAWN_EXPLICIT=present") {
		t.Fatalf("expected explicit env var in SpawnContained output, got:\n%s", text)
	}
}

func TestRunWithTimeoutCompletion(t *testing.T) {
	// 1. GroupByDefault natural completion populates ChildState + Completion and omits them from JSON.
	argv := fastExitArgv()
	cfg := timeout.DefaultTimeoutConfig()
	res, err := timeout.RunWithTimeout(argv[0], argv[1:], 5*time.Second, cfg)
	if err != nil || !res.Completed() {
		t.Fatalf("fast run failed: res=%+v err=%v", res, err)
	}
	if res.ChildState != timeout.ChildStateStarted {
		t.Fatalf("ChildState = %q, want %q", res.ChildState, timeout.ChildStateStarted)
	}
	if res.Completion == nil {
		t.Fatalf("expected non-nil Completion for GroupByDefault natural completion")
	}
	if res.Completion.Status != "empty" && res.Completion.Status != "unknown" {
		t.Fatalf("unexpected Completion status on fast exit: %+v", res.Completion)
	}
	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal TimeoutResult: %v", err)
	}
	var resMap map[string]any
	if err := json.Unmarshal(rawJSON, &resMap); err != nil {
		t.Fatalf("unmarshal TimeoutResult JSON: %v", err)
	}
	for _, forbidden := range []string{"completion", "Completion", "child_state", "ChildState", "identity", "Identity"} {
		if _, found := resMap[forbidden]; found {
			t.Fatalf("TimeoutResult JSON must exclude %q, got %s", forbidden, string(rawJSON))
		}
	}

	// 2. Non-zero exit preserves ExitCode, ChildState=started, and Completion.
	var nzCmd string
	var nzArgs []string
	if runtime.GOOS == "windows" {
		nzCmd = "cmd.exe"
		nzArgs = []string{"/C", "exit", "42"}
	} else {
		nzCmd = "/bin/sh"
		nzArgs = []string{"-c", "exit 42"}
	}
	resNZ, err := timeout.RunWithTimeout(nzCmd, nzArgs, 5*time.Second, timeout.DefaultTimeoutConfig())
	if err != nil || !resNZ.Completed() {
		t.Fatalf("nonzero run failed: res=%+v err=%v", resNZ, err)
	}
	if resNZ.ExitCode == nil || *resNZ.ExitCode != 42 {
		t.Fatalf("nonzero exit code = %+v, want 42", resNZ.ExitCode)
	}
	if resNZ.ChildState != timeout.ChildStateStarted {
		t.Fatalf("nonzero ChildState = %q, want %q", resNZ.ChildState, timeout.ChildStateStarted)
	}
	if resNZ.Completion == nil || (resNZ.Completion.Status != "empty" && resNZ.Completion.Status != "unknown") {
		t.Fatalf("nonzero Completion = %+v, want empty or unknown", resNZ.Completion)
	}

	// 3. GroupByDefault timeout populates ChildState=started and Completion.
	sleepArgv := longSleepArgv()
	cfgTO := timeout.DefaultTimeoutConfig()
	cfgTO.KillAfter = 100 * time.Millisecond
	resTO, err := timeout.RunWithTimeout(sleepArgv[0], sleepArgv[1:], 150*time.Millisecond, cfgTO)
	if err != nil || !resTO.TimedOut() {
		t.Fatalf("timeout run failed: res=%+v err=%v", resTO, err)
	}
	if resTO.ChildState != timeout.ChildStateStarted {
		t.Fatalf("timeout ChildState = %q, want %q", resTO.ChildState, timeout.ChildStateStarted)
	}
	if resTO.Completion == nil {
		t.Fatalf("expected non-nil Completion for GroupByDefault timeout")
	}
	if resTO.Completion.Status != "empty" && resTO.Completion.Status != "unknown" {
		t.Fatalf("unexpected Completion status on timeout: %+v", resTO.Completion)
	}

	// 4. Foreground sets ChildState=started and leaves Completion nil.
	cfgFG := timeout.DefaultTimeoutConfig()
	cfgFG.Grouping = timeout.Foreground
	resFG, err := timeout.RunWithTimeout(argv[0], argv[1:], 5*time.Second, cfgFG)
	if err != nil || !resFG.Completed() {
		t.Fatalf("foreground run failed: res=%+v err=%v", resFG, err)
	}
	if resFG.ChildState != timeout.ChildStateStarted {
		t.Fatalf("foreground ChildState = %q, want %q", resFG.ChildState, timeout.ChildStateStarted)
	}
	if resFG.Completion != nil {
		t.Fatalf("expected nil Completion for Foreground mode, got %+v", resFG.Completion)
	}

	// 5. Known pre-spawn failures (missing executable & invalid cwd/env) return ChildState=not_started and nil Completion.
	resMissing, err := timeout.RunWithTimeout("/nonexistent/sysprims-missing-binary", nil, time.Second, timeout.DefaultTimeoutConfig())
	if err == nil {
		t.Fatal("expected error for missing binary")
	}
	if resMissing == nil || resMissing.ChildState != timeout.ChildStateNotStarted {
		t.Fatalf("missing binary result = %+v, want ChildState=%q", resMissing, timeout.ChildStateNotStarted)
	}
	if resMissing.Completion != nil || resMissing.Identity != nil {
		t.Fatalf("missing binary must have nil Completion and Identity, got %+v", resMissing)
	}

	cfgBadCwd := timeout.DefaultTimeoutConfig()
	cfgBadCwd.Cwd = "bad\x00cwd"
	resBadCwd, err := timeout.RunWithTimeout(argv[0], argv[1:], time.Second, cfgBadCwd)
	if !syserror.IsCode(err, syserror.ErrInvalidArgument) {
		t.Fatalf("cwd NUL err = %v, want ErrInvalidArgument", err)
	}
	if resBadCwd == nil || resBadCwd.ChildState != timeout.ChildStateNotStarted {
		t.Fatalf("cwd NUL result = %+v, want ChildState=%q", resBadCwd, timeout.ChildStateNotStarted)
	}
}

func TestWindowsJobCleanupFailureOrdering(t *testing.T) {
	// 1. TerminateJobObject error closes the KILL_ON_JOB_CLOSE Job BEFORE waiting
	// on waitDone so the kernel close fallback can unblock the child exit wait.
	t.Run("terminate_error_closes_before_wait", func(t *testing.T) {
		waitDone := make(chan struct{})
		events := make([]string, 0, 3)
		observed := false
		fallbackCalled := false

		comp := timeout.CleanupWindowsJobOnTimeoutForTest(
			waitDone,
			500*time.Millisecond,
			func() error {
				events = append(events, "terminate_err")
				return syserror.System("injected TerminateJobObject failure", 5)
			},
			func() timeout.ContainmentCompletion {
				observed = true
				return timeout.ContainmentCompletion{Status: "empty", Observation: timeout.ObservationWindowsJobProcessIDList}
			},
			func() error {
				events = append(events, "close_job")
				close(waitDone)
				return nil
			},
			func() error {
				fallbackCalled = true
				return nil
			},
		)

		if comp.Status != "unknown" || comp.Observation != timeout.ObservationWindowsJobProcessIDList {
			t.Fatalf("comp = %+v, want unknown/%s", comp, timeout.ObservationWindowsJobProcessIDList)
		}
		if observed {
			t.Fatal("observeJob must not run after TerminateJobObject error closed the Job")
		}
		if fallbackCalled {
			t.Fatal("fallbackKill should not run when closeJob unblocked waitDone")
		}
		if !slices.Equal(events, []string{"terminate_err", "close_job"}) {
			t.Fatalf("events = %v, want [terminate_err close_job]", events)
		}
	})

	// 2. TerminateJobObject error + wedged waitDone still returns boundedly and invokes fallbackKill.
	t.Run("terminate_error_wedged_wait_bounded", func(t *testing.T) {
		waitDone := make(chan struct{})
		fallbackCalled := false
		start := time.Now()
		comp := timeout.CleanupWindowsJobOnTimeoutForTest(
			waitDone,
			40*time.Millisecond,
			func() error { return syserror.System("injected failure", 5) },
			func() timeout.ContainmentCompletion {
				return timeout.ContainmentCompletion{Status: "empty", Observation: timeout.ObservationWindowsJobProcessIDList}
			},
			func() error { return nil },
			func() error {
				fallbackCalled = true
				close(waitDone)
				return nil
			},
		)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("bounded cleanup took too long: %v", elapsed)
		}
		if !fallbackCalled {
			t.Fatal("expected fallbackKill when waitDone remained blocked after closeJob")
		}
		if comp.Status != "unknown" {
			t.Fatalf("comp.Status = %q, want unknown", comp.Status)
		}
	})

	// 3. TerminateJobObject succeeds but waitDone stalls: observe runs before close,
	// close runs as fallback, and optimistic "empty" is downgraded to "unknown".
	t.Run("stalled_wait_observes_then_closes_and_refuses_optimistic_empty", func(t *testing.T) {
		waitDone := make(chan struct{})
		events := make([]string, 0, 4)
		comp := timeout.CleanupWindowsJobOnTimeoutForTest(
			waitDone,
			30*time.Millisecond,
			func() error {
				events = append(events, "terminate_ok")
				return nil
			},
			func() timeout.ContainmentCompletion {
				events = append(events, "observe")
				return timeout.ContainmentCompletion{Status: "empty", Observation: timeout.ObservationWindowsJobProcessIDList}
			},
			func() error {
				events = append(events, "close_job")
				close(waitDone)
				return nil
			},
			nil,
		)
		if !slices.Equal(events, []string{"terminate_ok", "observe", "close_job"}) {
			t.Fatalf("events = %v, want [terminate_ok observe close_job]", events)
		}
		if comp.Status != "unknown" {
			t.Fatalf("comp.Status = %q, want unknown when leader had not exited before close fallback", comp.Status)
		}
	})

	// 4. Natural completion path: TerminateJobObject error closes Job and returns unknown.
	t.Run("complete_terminate_error_closes_and_unknown", func(t *testing.T) {
		closed := false
		comp := timeout.CleanupWindowsJobOnCompleteForTest(
			func() error { return syserror.System("injected failure", 5) },
			func() timeout.ContainmentCompletion {
				return timeout.ContainmentCompletion{Status: "empty", Observation: timeout.ObservationWindowsJobProcessIDList}
			},
			func() error {
				closed = true
				return nil
			},
		)
		if !closed {
			t.Fatal("expected closeJob on complete TerminateJobObject failure")
		}
		if comp.Status != "unknown" {
			t.Fatalf("comp.Status = %q, want unknown", comp.Status)
		}
	})
}
