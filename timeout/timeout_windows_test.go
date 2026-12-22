// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package timeout_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/3leaps/sysprims/syserror"
	"github.com/3leaps/sysprims/timeout"
	"golang.org/x/sys/windows"
)

func TestWindowsSpawnContainedEmptyPathFailsClosed(t *testing.T) {
	_, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{"cmd.exe", "/C", "exit", "0"},
		Env:  map[string]string{"PATH": ""},
	})
	if !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("expected ErrNotFound with empty PATH, got %v", err)
	}
}

func TestWindowsSpawnContainedBatchNeutralizesMetacharacters(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "safe.bat")
	sentinel := filepath.Join(dir, "injected.txt")
	if err := os.WriteFile(script, []byte("@echo off\r\nexit /b 0\r\n"), 0o600); err != nil {
		t.Fatalf("write batch script: %v", err)
	}

	h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{
			script,
			`"`,
			`& echo pwned > "` + sentinel + `" & rem `,
			`%COMSPEC%`,
		},
	})
	if err != nil {
		t.Fatalf("SpawnContained(.bat) failed: %v", err)
	}
	defer func() { _ = h.Close() }()

	snap, err := h.Wait(5 * time.Second)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if snap.LeaderStatus != "completed" {
		t.Fatalf("leader_status = %q, want completed", snap.LeaderStatus)
	}
	if snap.TreeKillReliability != timeout.ReliabilityGuaranteed {
		t.Fatalf("reliability = %q, want guaranteed", snap.TreeKillReliability)
	}
	if snap.BoundaryStrength != timeout.BoundaryKernelEnforcedJob {
		t.Fatalf("boundary = %q, want kernel_enforced_job", snap.BoundaryStrength)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("sentinel file %s must not be created (CVE-2024-24576 regression)", sentinel)
	}
}

func TestWindowsSpawnContainedRelativeCwdAndScript(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	script := filepath.Join(sub, "run.cmd")
	marker := filepath.Join(sub, "ran.txt")
	if err := os.WriteFile(script, []byte("@echo off\r\necho ok > ran.txt\r\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	cwd := sub
	h, err := timeout.SpawnContained(timeout.SpawnContainedConfig{
		Argv: []string{`.\run.cmd`},
		Cwd:  &cwd,
	})
	if err != nil {
		t.Fatalf("SpawnContained(relative script + cwd) failed: %v", err)
	}
	defer func() { _ = h.Close() }()

	snap, err := h.Wait(5 * time.Second)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if snap.LeaderStatus != "completed" {
		t.Fatalf("leader_status = %q, want completed", snap.LeaderStatus)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("expected marker %s to exist: %v", marker, statErr)
	}
}

func TestWindowsSpawnContainedRapidFastExitLoop(t *testing.T) {
	for i := 0; i < 20; i++ {
		h := spawnTrue(t)
		snap, err := h.Wait(5 * time.Second)
		if err != nil {
			_ = h.Close()
			t.Fatalf("iter %d wait: %v", i, err)
		}
		if snap.LeaderStatus != "completed" {
			_ = h.Close()
			t.Fatalf("iter %d leader_status=%q", i, snap.LeaderStatus)
		}
		if err := h.Close(); err != nil {
			t.Fatalf("iter %d close: %v", i, err)
		}
	}
}

// TestWindowsWaitDrainEscapedPipeHolder verifies that when a descendant holds an
// inherited stdout pipe write handle past RunWithTimeout's kill/drain window,
// RunWithTimeout returns within a bounded outer watchdog and leaves no leaked
// pipe-reader goroutines.
func TestWindowsWaitDrainEscapedPipeHolder(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "holder.ready")
	doneFile := filepath.Join(dir, "holder.done")
	// Holder switches away from the repo/test CWD immediately, emits HOLDER_STARTED
	// to inherited stdout itself, creates readyFile so the leader exits only after
	// the descendant has started and written, holds the inherited stdout pipe open
	// for ~3s, and writes doneFile on exit so t.Cleanup never leaves orphan processes.
	holderScript := filepath.Join(dir, "holder.cmd")
	if err := os.WriteFile(holderScript, []byte(
		"@echo off\r\ncd /d \"%TEMP%\"\r\necho HOLDER_STARTED\r\necho alive > \""+readyFile+"\"\r\nping -n 4 127.0.0.1 >nul\r\necho done > \""+doneFile+"\"\r\n",
	), 0o600); err != nil {
		t.Fatalf("write holder script: %v", err)
	}
	leaderScript := filepath.Join(dir, "leader.cmd")
	if err := os.WriteFile(leaderScript, []byte(
		"@echo off\r\ncd /d \"%TEMP%\"\r\nstart /B \"\" cmd.exe /C \""+holderScript+"\"\r\n"+
			":wait\r\nif not exist \""+readyFile+"\" (\r\n"+
			"  ping -n 1 -w 50 127.0.0.1 >nul\r\n"+
			"  goto wait\r\n"+
			")\r\nexit /b 0\r\n",
	), 0o600); err != nil {
		t.Fatalf("write leader script: %v", err)
	}
	t.Cleanup(func() {
		waitUntil := time.Now().Add(6 * time.Second)
		for time.Now().Before(waitUntil) {
			if _, err := os.Stat(doneFile); err == nil {
				time.Sleep(100 * time.Millisecond)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})

	beforeGoroutines := runtime.NumGoroutine()
	done := make(chan struct{})
	var runErr error
	var outcome *timeout.TimeoutResult

	start := time.Now()
	go func() {
		defer close(done)
		outcome, runErr = timeout.RunWithTimeout(
			"cmd.exe",
			[]string{"/C", leaderScript},
			2*time.Second,
			timeout.TimeoutConfig{
				Grouping:       timeout.Foreground,
				MaxStdoutBytes: 4096,
				MaxStderrBytes: 4096,
			},
		)
	}()

	// Bounded outer watchdog: leader exits quickly once holder writes HOLDER_STARTED,
	// so RunWithTimeout + waitDrain must return well before the holder's ~5s sleep ends.
	const watchdog = 3 * time.Second
	select {
	case <-done:
		elapsed := time.Since(start)
		if runErr != nil {
			t.Fatalf("RunWithTimeout failed unexpectedly: %v", runErr)
		}
		if outcome == nil {
			t.Fatalf("RunWithTimeout returned nil outcome")
		}
		if !bytes.Contains(outcome.Stdout, []byte("HOLDER_STARTED")) {
			t.Fatalf("expected holder stdout marker proving descendant pipe inheritance, got %q", string(outcome.Stdout))
		}
		if _, err := os.Stat(readyFile); err != nil {
			t.Fatalf("expected holder readyFile to exist: %v", err)
		}
		t.Logf("RunWithTimeout(Foreground, escaped pipe holder) returned in %v (status=%s)", elapsed, outcome.Status)
	case <-time.After(watchdog):
		t.Fatalf("waitDrain hang confirmed: RunWithTimeout did not return within %v while escaped descendant held pipe write handle", watchdog)
	}

	// Allow brief goroutine wind-down, then verify neither stdout nor stderr
	// collector goroutine remains wedged.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && runtime.NumGoroutine() > beforeGoroutines {
		time.Sleep(25 * time.Millisecond)
	}
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > beforeGoroutines {
		t.Fatalf("goroutine leak after waitDrain return: before=%d after=%d", beforeGoroutines, afterGoroutines)
	}
}

func TestWindowsTerminateJobErrorClosesJobFallback(t *testing.T) {
	timeout.SetWindowsTerminateJobForTest(func(windows.Handle, uint32) error {
		return windows.ERROR_ACCESS_DENIED
	})
	t.Cleanup(func() { timeout.SetWindowsTerminateJobForTest(nil) })

	cfg := timeout.DefaultTimeoutConfig()
	start := time.Now()
	res, err := timeout.RunWithTimeout(
		"ping.exe",
		[]string{"-n", "30", "127.0.0.1"},
		150*time.Millisecond,
		cfg,
	)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunWithTimeout failed unexpectedly: %v", err)
	}
	if res == nil || !res.TimedOut() {
		t.Fatalf("expected timed_out result, got %+v", res)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("RunWithTimeout blocked for %v after TerminateJobObject error (close fallback failed)", elapsed)
	}
	if res.ChildState != timeout.ChildStateStarted {
		t.Fatalf("ChildState = %q, want %q", res.ChildState, timeout.ChildStateStarted)
	}
	if res.Completion == nil || res.Completion.Status != "unknown" {
		t.Fatalf("expected Completion.Status=unknown after TerminateJobObject failure, got %+v", res.Completion)
	}
}

func TestWindowsUnixLaunchChannelRefusedBeforeSpawn(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "should_not_exist.txt")
	ch := make(chan timeout.UnixLaunchInfo, 1)
	cfg := timeout.DefaultTimeoutConfig()
	cfg.Cwd = dir
	cfg.UnixLaunch = ch

	res, err := timeout.RunWithTimeout("cmd.exe", []string{"/C", "echo>should_not_exist.txt"}, 5*time.Second, cfg)
	if !syserror.IsCode(err, syserror.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported for UnixLaunch on Windows, got %v", err)
	}
	if res == nil || res.ChildState != timeout.ChildStateNotStarted {
		t.Fatalf("expected ChildState=not_started, got %+v", res)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("child must not spawn when UnixLaunch is refused on Windows")
	}
	select {
	case info, ok := <-ch:
		t.Fatalf("expected no send and channel open on Windows refusal, got info=%+v ok=%v", info, ok)
	default:
	}
}

func TestWindowsRunWithTimeoutFastExitLoop(t *testing.T) {
	for i := 0; i < 20; i++ {
		res, err := timeout.RunWithTimeout("cmd.exe", []string{"/C", "exit", "0"}, 5*time.Second, timeout.DefaultTimeoutConfig())
		if err != nil {
			t.Fatalf("iter %d RunWithTimeout failed: %v", i, err)
		}
		if res == nil || !res.Completed() || res.ExitCode == nil || *res.ExitCode != 0 {
			t.Fatalf("iter %d unexpected result: %+v", i, res)
		}
		if res.ChildState != timeout.ChildStateStarted {
			t.Fatalf("iter %d ChildState=%q", i, res.ChildState)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("iter %d expected non-nil Identity, got %+v", i, res.Identity)
		}
		if res.Completion == nil || res.Completion.Status != "empty" {
			t.Fatalf("iter %d Completion=%+v, want empty", i, res.Completion)
		}
	}
}

func TestWindowsRunWithTimeoutSuspendedJobTreeKill(t *testing.T) {
	dir := t.TempDir()
	readyFile := filepath.Join(dir, "child.ready")
	afterFile := filepath.Join(dir, "child.after")
	descendant := filepath.Join(dir, "desc.cmd")
	if err := os.WriteFile(descendant, []byte(
		"@echo off\r\necho ready > \""+readyFile+"\"\r\nping -n 30 127.0.0.1 >nul\r\necho survived > \""+afterFile+"\"\r\n",
	), 0o600); err != nil {
		t.Fatalf("write descendant: %v", err)
	}
	leader := filepath.Join(dir, "leader.cmd")
	if err := os.WriteFile(leader, []byte(
		"@echo off\r\nstart /B \"\" cmd.exe /C \""+descendant+"\"\r\nping -n 30 127.0.0.1 >nul\r\n",
	), 0o600); err != nil {
		t.Fatalf("write leader: %v", err)
	}

	cfg := timeout.DefaultTimeoutConfig()
	cfg.MaxStdoutBytes = 4096
	cfg.MaxStderrBytes = 4096
	res, err := timeout.RunWithTimeout(leader, nil, 600*time.Millisecond, cfg)
	if err != nil {
		t.Fatalf("RunWithTimeout failed: %v", err)
	}
	if res == nil || !res.TimedOut() {
		t.Fatalf("expected timed_out result, got %+v", res)
	}
	if res.TreeKillReliability == nil || *res.TreeKillReliability != timeout.ReliabilityGuaranteed {
		t.Fatalf("TreeKillReliability = %+v, want guaranteed", res.TreeKillReliability)
	}
	if res.Identity == nil || res.Identity.PID == 0 {
		t.Fatalf("expected non-nil Identity, got %+v", res.Identity)
	}
	if res.Completion == nil || res.Completion.Status != "empty" {
		t.Fatalf("Completion = %+v, want empty", res.Completion)
	}
	if _, statErr := os.Stat(afterFile); !os.IsNotExist(statErr) {
		t.Fatalf("descendant unexpectedly survived Job termination")
	}
}

func TestWindowsRunWithTimeoutBatchCVE202424576AndRelativeCwd(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "safe.bat")
	sentinel := filepath.Join(dir, "injected.txt")
	marker := filepath.Join(dir, "ran.txt")
	if err := os.WriteFile(script, []byte("@echo off\r\necho ok > ran.txt\r\nexit /b 0\r\n"), 0o600); err != nil {
		t.Fatalf("write batch: %v", err)
	}

	cfg := timeout.DefaultTimeoutConfig()
	cfg.Cwd = dir
	res, err := timeout.RunWithTimeout(
		`.\safe.bat`,
		[]string{`"`, `& echo pwned > "` + sentinel + `" & rem `, `%COMSPEC%`},
		5*time.Second,
		cfg,
	)
	if err != nil || res == nil || !res.Completed() {
		t.Fatalf("RunWithTimeout(.bat) failed: res=%+v err=%v", res, err)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("sentinel file %s must not be created", sentinel)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("expected marker %s to exist: %v", marker, statErr)
	}
}

func TestWindowsRunWithTimeoutEnvClearBareVsAbsolute(t *testing.T) {
	const sentinelKey = "SYSPRIMS_WIN_ENV_SENTINEL"
	t.Setenv(sentinelKey, "parent_secret")

	// 1. Bare program name with EnvClear=true and empty map fails closed (no PATH).
	cfgBare := timeout.DefaultTimeoutConfig()
	cfgBare.EnvClear = true
	cfgBare.Env = map[string]string{}
	resBare, err := timeout.RunWithTimeout("cmd.exe", []string{"/C", "exit", "0"}, 5*time.Second, cfgBare)
	if !syserror.IsCode(err, syserror.ErrNotFound) {
		t.Fatalf("bare cmd.exe with EnvClear+empty map err = %v, want ErrNotFound", err)
	}
	if resBare == nil || resBare.ChildState != timeout.ChildStateNotStarted || resBare.Identity != nil {
		t.Fatalf("expected not_started with nil Identity, got %+v", resBare)
	}

	// 2. Absolute executable with EnvClear=true + empty map runs with cleared env.
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}
	cfgAbsEmpty := timeout.DefaultTimeoutConfig()
	cfgAbsEmpty.EnvClear = true
	cfgAbsEmpty.Env = map[string]string{}
	cfgAbsEmpty.MaxStdoutBytes = 65536
	resAbsEmpty, err := timeout.RunWithTimeout(comspec, []string{"/C", "set"}, 5*time.Second, cfgAbsEmpty)
	if err != nil || resAbsEmpty == nil || !resAbsEmpty.Completed() {
		t.Fatalf("absolute cmd.exe with EnvClear+empty map failed: res=%+v err=%v", resAbsEmpty, err)
	}
	if strings.Contains(string(resAbsEmpty.Stdout), sentinelKey) {
		t.Fatalf("parent sentinel leaked with EnvClear+empty map:\n%s", string(resAbsEmpty.Stdout))
	}

	// 3. Explicit case-colliding override folds deterministically on Windows.
	cfgCase := timeout.DefaultTimeoutConfig()
	cfgCase.EnvClear = true
	cfgCase.Env = map[string]string{
		"SYSPRIMS_CASE": "upper",
		"sysprims_case": "lower",
		"SystemRoot":    os.Getenv("SystemRoot"),
	}
	cfgCase.MaxStdoutBytes = 65536
	resCase, err := timeout.RunWithTimeout(comspec, []string{"/C", "set"}, 5*time.Second, cfgCase)
	if err != nil || resCase == nil || !resCase.Completed() {
		t.Fatalf("case-collision run failed: res=%+v err=%v", resCase, err)
	}
	if !strings.Contains(string(resCase.Stdout), "sysprims_case=lower") {
		t.Fatalf("expected deterministic folded override sysprims_case=lower, got:\n%s", string(resCase.Stdout))
	}
}

func TestWindowsRunWithTimeoutFailClosedOnJobErrors(t *testing.T) {
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	}

	// 1. Pre-canceled context never creates a child.
	t.Run("pre_canceled_context_not_created", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "ran.txt")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		cfg := timeout.DefaultTimeoutConfig()
		cfg.Cwd = dir
		res, err := timeout.RunWithTimeoutContext(ctx, comspec, []string{"/C", "echo>ran.txt"}, 5*time.Second, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted || res.Identity != nil {
			t.Fatalf("expected not_started with nil Identity, got %+v", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("child must not execute on pre-canceled context")
		}
	})

	// 1b. Cancellation during Job preparation is caught immediately before CreateProcessW
	// and unwinds cleanly without creating a child (Identity == nil).
	t.Run("cancel_during_job_preparation_never_creates_child", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "ran.txt")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		timeout.SetWindowsCreateJobForTest(func() (windows.Handle, error) {
			job, jErr := windows.CreateJobObject(nil, nil)
			cancel()
			return job, jErr
		})
		t.Cleanup(func() { timeout.SetWindowsCreateJobForTest(nil) })

		cfg := timeout.DefaultTimeoutConfig()
		cfg.Cwd = dir
		res, err := timeout.RunWithTimeoutContext(ctx, comspec, []string{"/C", "echo>ran.txt"}, 5*time.Second, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted || res.Identity != nil {
			t.Fatalf("expected not_started with nil Identity, got %+v", res)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("child must not execute when canceled during Job preparation")
		}
	})

	// 2. CreateJobObject failure fails closed before CreateProcessW.
	t.Run("create_job_error_fails_closed", func(t *testing.T) {
		timeout.SetWindowsCreateJobForTest(func() (windows.Handle, error) {
			return 0, syserror.GroupCreationFailed("injected CreateJobObject failure")
		})
		t.Cleanup(func() { timeout.SetWindowsCreateJobForTest(nil) })

		res, err := timeout.RunWithTimeout(comspec, []string{"/C", "exit", "0"}, 5*time.Second, timeout.DefaultTimeoutConfig())
		if !syserror.IsCode(err, syserror.ErrGroupCreationFailed) {
			t.Fatalf("expected ErrGroupCreationFailed, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted || res.Identity != nil {
			t.Fatalf("expected not_started with nil Identity, got %+v", res)
		}
	})

	// 3. AssignProcessToJobObject failure terminates & reaps suspended child
	// before ResumeThread -> ChildStateNotStarted, Identity preserved, zero user execution.
	t.Run("assign_job_error_reaps_suspended_without_execution", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "ran.txt")
		timeout.SetWindowsAssignJobForTest(func(windows.Handle, windows.Handle) error {
			return windows.ERROR_ACCESS_DENIED
		})
		t.Cleanup(func() { timeout.SetWindowsAssignJobForTest(nil) })

		cfg := timeout.DefaultTimeoutConfig()
		cfg.Cwd = dir
		res, err := timeout.RunWithTimeout(comspec, []string{"/C", "echo>ran.txt"}, 5*time.Second, cfg)
		if !syserror.IsCode(err, syserror.ErrGroupCreationFailed) {
			t.Fatalf("expected ErrGroupCreationFailed, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted {
			t.Fatalf("expected ChildState=not_started after clean suspended reap, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("expected preserved Identity for created-then-reaped suspended child, got %+v", res.Identity)
		}
		if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
			t.Fatal("user command must not execute when AssignProcessToJobObject fails")
		}
	})

	// 4. AssignProcessToJobObject failure + unconfirmed suspended reap -> ChildStateIndeterminate.
	t.Run("assign_job_error_unconfirmed_reap_indeterminate", func(t *testing.T) {
		timeout.SetWindowsAssignJobForTest(func(windows.Handle, windows.Handle) error {
			return windows.ERROR_ACCESS_DENIED
		})
		timeout.SetWindowsTerminateSuspendedForTest(func(proc windows.Handle) error {
			// Still terminate the real suspended process to avoid leaking it in CI,
			// but return an injected reap error to verify indeterminate classification.
			_ = windows.TerminateProcess(proc, 1)
			_, _ = windows.WaitForSingleObject(proc, 5000)
			return windows.ERROR_ACCESS_DENIED
		})
		t.Cleanup(func() {
			timeout.SetWindowsAssignJobForTest(nil)
			timeout.SetWindowsTerminateSuspendedForTest(nil)
		})

		res, err := timeout.RunWithTimeout(comspec, []string{"/C", "exit", "0"}, 5*time.Second, timeout.DefaultTimeoutConfig())
		if !syserror.IsCode(err, syserror.ErrSystem) {
			t.Fatalf("expected ErrSystem on unconfirmed suspended cleanup, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateIndeterminate {
			t.Fatalf("expected ChildState=indeterminate, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("expected preserved Identity, got %+v", res.Identity)
		}
		if res.Completion == nil || res.Completion.Status != "unknown" {
			t.Fatalf("expected unknown Completion, got %+v", res.Completion)
		}
	})

	// 5. IsProcessInJob returns false -> fails closed, ChildStateNotStarted.
	t.Run("is_process_in_job_false_fails_closed", func(t *testing.T) {
		timeout.SetWindowsIsProcessInJobForTest(func(windows.Handle, windows.Handle) (bool, error) {
			return false, nil
		})
		t.Cleanup(func() { timeout.SetWindowsIsProcessInJobForTest(nil) })

		res, err := timeout.RunWithTimeout(comspec, []string{"/C", "exit", "0"}, 5*time.Second, timeout.DefaultTimeoutConfig())
		if !syserror.IsCode(err, syserror.ErrGroupCreationFailed) {
			t.Fatalf("expected ErrGroupCreationFailed, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateNotStarted {
			t.Fatalf("expected ChildState=not_started, got %+v", res)
		}
	})

	// 6. ResumeThread returning unexpected suspend count (!= 1) -> ChildStateIndeterminate.
	t.Run("unexpected_resume_count_indeterminate", func(t *testing.T) {
		timeout.SetWindowsResumeThreadForTest(func(windows.Handle) (uint32, error) {
			return 2, nil
		})
		t.Cleanup(func() { timeout.SetWindowsResumeThreadForTest(nil) })

		res, err := timeout.RunWithTimeout(comspec, []string{"/C", "exit", "0"}, 5*time.Second, timeout.DefaultTimeoutConfig())
		if !syserror.IsCode(err, syserror.ErrSystem) {
			t.Fatalf("expected ErrSystem on unexpected suspend count, got %v", err)
		}
		if res == nil || res.ChildState != timeout.ChildStateIndeterminate {
			t.Fatalf("expected ChildState=indeterminate, got %+v", res)
		}
		if res.Identity == nil || res.Identity.PID == 0 {
			t.Fatalf("expected preserved Identity, got %+v", res.Identity)
		}
		if res.Completion == nil {
			t.Fatalf("expected non-nil Completion on indeterminate resume, got %+v", res)
		}
	})
}
