// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build windows

package timeout

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/3leaps/sysprims/signal"
	"github.com/3leaps/sysprims/syserror"
	"golang.org/x/sys/windows"
)

const (
	winWindowsEpochDiff100Ns    uint64 = 116444736000000000
	initialJobProcessIDCapacity        = 64
	winSuspendCountError        uint32 = ^uint32(0)
	suspendedCleanupWaitMS      uint32 = 5_000
)

var (
	modkernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procIsProcessInJob = modkernel32.NewProc("IsProcessInJob")
	procSearchPathW    = modkernel32.NewProc("SearchPathW")

	// windowsSpawnInheritLock serializes the brief window where temporary NUL
	// stdio handles are marked inheritable for CreateProcessW with
	// PROC_THREAD_ATTRIBUTE_HANDLE_LIST, preventing concurrent SpawnContained
	// calls from exposing handles to sibling spawns.
	windowsSpawnInheritLock sync.Mutex

	windowsCreateJobFnForTest          atomic.Value // stores func() (windows.Handle, error)
	windowsAssignJobFnForTest          atomic.Value // stores func(windows.Handle, windows.Handle) error
	windowsIsProcessInJobFnForTest     atomic.Value // stores func(windows.Handle, windows.Handle) (bool, error)
	windowsResumeThreadFnForTest       atomic.Value // stores func(windows.Handle) (uint32, error)
	windowsTerminateJobFnForTest       atomic.Value // stores func(windows.Handle, uint32) error
	windowsTerminateSuspendedFnForTest atomic.Value // stores func(windows.Handle) error
)

func callWindowsCreateJob() (windows.Handle, error) {
	if v := windowsCreateJobFnForTest.Load(); v != nil {
		if fn, ok := v.(func() (windows.Handle, error)); ok && fn != nil {
			return fn()
		}
	}
	return createKillOnCloseJob()
}

func callWindowsAssignProcessToJob(job, proc windows.Handle) error {
	if v := windowsAssignJobFnForTest.Load(); v != nil {
		if fn, ok := v.(func(windows.Handle, windows.Handle) error); ok && fn != nil {
			return fn(job, proc)
		}
	}
	return windows.AssignProcessToJobObject(job, proc)
}

func callWindowsIsProcessInJob(proc, job windows.Handle) (bool, error) {
	if v := windowsIsProcessInJobFnForTest.Load(); v != nil {
		if fn, ok := v.(func(windows.Handle, windows.Handle) (bool, error)); ok && fn != nil {
			return fn(proc, job)
		}
	}
	return isProcessInJob(proc, job)
}

func callWindowsResumeThread(thread windows.Handle) (uint32, error) {
	if v := windowsResumeThreadFnForTest.Load(); v != nil {
		if fn, ok := v.(func(windows.Handle) (uint32, error)); ok && fn != nil {
			return fn(thread)
		}
	}
	return windows.ResumeThread(thread)
}

func callWindowsTerminateJob(job windows.Handle, exitCode uint32) error {
	if v := windowsTerminateJobFnForTest.Load(); v != nil {
		if fn, ok := v.(func(windows.Handle, uint32) error); ok && fn != nil {
			return fn(job, exitCode)
		}
	}
	return windows.TerminateJobObject(job, exitCode)
}

func callTerminateAndReapSuspended(proc windows.Handle) error {
	if v := windowsTerminateSuspendedFnForTest.Load(); v != nil {
		if fn, ok := v.(func(windows.Handle) error); ok && fn != nil {
			return fn(proc)
		}
	}
	return terminateAndReapSuspended(proc)
}

func unixLaunchSupported() bool { return false }

func errnoCode(err error) int32 {
	var errno windows.Errno
	if errors.As(err, &errno) {
		return int32(errno) // #nosec G115 -- Windows error code fits in int32
	}
	return 0
}

func mapSpawnError(command string, err error) error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return syserror.NotFoundCommand(command)
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return syserror.PermissionDeniedCommand(command)
	}
	return syserror.SpawnFailed(err.Error())
}

func isProcessInJob(process, job windows.Handle) (bool, error) {
	var result int32
	r1, _, callErr := procIsProcessInJob.Call(
		uintptr(process),
		uintptr(job),
		uintptr(unsafe.Pointer(&result)), // #nosec G103 -- required by IsProcessInJob syscall signature
	)
	if r1 == 0 {
		return false, callErr
	}
	return result != 0, nil
}

func encodeUTF16Nul(s string) ([]uint16, error) {
	if indexByteZero(s) {
		return nil, syserror.InvalidArgument("value must not contain interior NUL")
	}
	return append(encodeUTF16(s), 0), nil
}

func searchPathExplicitW(searchPath, fileName, ext string) ([]uint16, bool) {
	spNul, err := encodeUTF16Nul(searchPath)
	if err != nil {
		return nil, false
	}
	fileNul, err := encodeUTF16Nul(fileName)
	if err != nil {
		return nil, false
	}
	var extPtr uintptr
	var extNul []uint16
	if ext != "" {
		extNul, err = encodeUTF16Nul(ext)
		if err != nil {
			return nil, false
		}
		extPtr = uintptr(unsafe.Pointer(&extNul[0])) // #nosec G103 -- required by SearchPathW syscall signature
	}

	needed, _, _ := procSearchPathW.Call(
		uintptr(unsafe.Pointer(&spNul[0])),   // #nosec G103 -- explicit PATH buffer
		uintptr(unsafe.Pointer(&fileNul[0])), // #nosec G103 -- filename buffer
		extPtr,
		0,
		0,
		0,
	)
	runtime.KeepAlive(spNul)
	runtime.KeepAlive(fileNul)
	runtime.KeepAlive(extNul)
	if needed == 0 {
		return nil, false
	}

	buf := make([]uint16, needed+1)
	written, _, _ := procSearchPathW.Call(
		uintptr(unsafe.Pointer(&spNul[0])),   // #nosec G103 -- explicit PATH buffer
		uintptr(unsafe.Pointer(&fileNul[0])), // #nosec G103 -- filename buffer
		extPtr,
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&buf[0])), // #nosec G103 -- output path buffer
		0,
	)
	runtime.KeepAlive(spNul)
	runtime.KeepAlive(fileNul)
	runtime.KeepAlive(extNul)
	if written == 0 || int(written) >= len(buf) {
		return nil, false
	}
	return buf[:written], true
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func absolutizeWindowsPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func resolveWindowsProgram(program, cwd, effectivePath string) ([]uint16, error) {
	if program == "" {
		return nil, syserror.InvalidArgument("program must not be empty")
	}
	if indexByteZero(program) {
		return nil, syserror.InvalidArgument("program must not contain interior NUL")
	}

	hasSep := strings.ContainsAny(program, `\/:`)
	if hasSep {
		candidate := program
		if cwd != "" && !filepath.IsAbs(program) {
			candidate = filepath.Join(cwd, program)
		}
		resolved := candidate
		if isRegularFile(candidate) {
			resolved = absolutizeWindowsPath(candidate)
		} else if filepath.Ext(candidate) == "" && isRegularFile(candidate+".exe") {
			resolved = absolutizeWindowsPath(candidate + ".exe")
		} else {
			resolved = absolutizeWindowsPath(candidate)
		}
		return encodeUTF16(resolved), nil
	}

	// Bare program name: search ONLY the explicit effective PATH (never fall
	// back to ambient SearchPathW(NULL) or CreateProcessW CWD lookup).
	if effectivePath == "" {
		return nil, syserror.NotFoundCommand(program)
	}
	if found, ok := searchPathExplicitW(effectivePath, program, ".exe"); ok {
		return found, nil
	}
	return nil, syserror.NotFoundCommand(program)
}

func resolveCmdExe() ([]uint16, error) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, syserror.System("GetSystemDirectoryW failed while locating cmd.exe: "+err.Error(), errnoCode(err))
	}
	cmdPath := filepath.Join(sysDir, "cmd.exe")
	if !isRegularFile(cmdPath) {
		return nil, syserror.NotFoundCommand("cmd.exe")
	}
	return encodeUTF16(cmdPath), nil
}

func openInheritableNul(forRead bool) (windows.Handle, error) {
	nulName, err := windows.UTF16PtrFromString("NUL")
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	access := uint32(windows.GENERIC_WRITE)
	if forRead {
		access = windows.GENERIC_READ
	}
	return windows.CreateFile(
		nulName,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		&sa,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
}

func terminateAndReapSuspended(proc windows.Handle) error {
	if err := windows.TerminateProcess(proc, 1); err != nil {
		if ev, wErr := windows.WaitForSingleObject(proc, 0); wErr != nil || ev != windows.WAIT_OBJECT_0 {
			return err
		}
	}
	ev, err := windows.WaitForSingleObject(proc, suspendedCleanupWaitMS)
	if err != nil {
		return err
	}
	if ev != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("WaitForSingleObject timed out or returned %d while reaping suspended child", ev)
	}
	return nil
}

func captureWindowsContainmentIdentity(proc windows.Handle, pid uint32) ContainmentIdentity {
	id := ContainmentIdentity{PID: pid}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user); err == nil {
		create100Ns := (uint64(creation.HighDateTime) << 32) | uint64(creation.LowDateTime)
		if create100Ns > winWindowsEpochDiff100Ns {
			id.StartTimeUnixMS = (create100Ns - winWindowsEpochDiff100Ns) / 10000
		}
	}
	var pathBuf [windows.MAX_PATH * 2]uint16
	pathLen := uint32(len(pathBuf))
	if err := windows.QueryFullProcessImageName(proc, 0, &pathBuf[0], &pathLen); err == nil && pathLen > 0 {
		id.ExePath = windows.UTF16ToString(pathBuf[:pathLen])
	}
	return id
}

func parentEnvPairsWindows() [][2]string {
	raw := os.Environ()
	out := make([][2]string, 0, len(raw))
	for _, entry := range raw {
		if len(entry) < 2 {
			continue
		}
		// Start searching at index 1 so Windows per-drive variables like "=C:=C:\dir" keep "=C:" as key.
		idx := strings.IndexByte(entry[1:], '=')
		if idx < 0 {
			continue
		}
		sep := idx + 1
		out = append(out, [2]string{entry[:sep], entry[sep+1:]})
	}
	return out
}

type jobObjectBasicProcessIDListHeader struct {
	NumberOfAssignedProcesses uint32
	NumberOfProcessIdsInList  uint32
}

func queryJobProcessSnapshot(job windows.Handle, capacity int) (assigned int, pids []uint32, retryCap int, ok bool) {
	if capacity <= 0 || capacity >= MaxCompletionObservedPIDs {
		return 0, nil, 0, false
	}
	wordSize := int(unsafe.Sizeof(uintptr(0)))
	headerWords := int(unsafe.Sizeof(jobObjectBasicProcessIDListHeader{})) / wordSize
	if headerWords < 1 {
		headerWords = 1
	}
	words := make([]uintptr, headerWords+capacity)
	byteLen := uint32(len(words) * wordSize) // #nosec G115 -- bounded by MaxCompletionObservedPIDs

	var pinner runtime.Pinner
	pinner.Pin(&words[0])
	defer pinner.Unpin()

	err := windows.QueryInformationJobObject(
		job,
		windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&words[0])), // #nosec G103 -- pinned JOBOBJECT_BASIC_PROCESS_ID_LIST buffer
		byteLen,
		nil,
	)
	header := (*jobObjectBasicProcessIDListHeader)(unsafe.Pointer(&words[0])) // #nosec G103 -- aligned header at offset 0
	assigned = int(header.NumberOfAssignedProcesses)
	listed := int(header.NumberOfProcessIdsInList)
	if err != nil {
		if errors.Is(err, windows.ERROR_MORE_DATA) {
			req := assigned
			if listed > req {
				req = listed
			}
			return 0, nil, req, false
		}
		return 0, nil, 0, false
	}
	if listed > capacity || listed >= MaxCompletionObservedPIDs {
		return 0, nil, 0, false
	}
	pids = make([]uint32, 0, listed)
	for i := 0; i < listed; i++ {
		raw := words[headerWords+i]
		if raw == 0 || raw > uintptr(MaxSafePID) {
			return 0, nil, 0, false
		}
		pids = append(pids, uint32(raw)) // #nosec G115 -- validated 1 <= raw <= MaxSafePID
	}
	return assigned, pids, 0, true
}

func observeWindowsJobCompletion(job windows.Handle) ContainmentCompletion {
	capacity := initialJobProcessIDCapacity
	for attempt := 0; attempt <= MaxCompletionObservationRetries; attempt++ {
		assigned, pids, retryCap, ok := queryJobProcessSnapshot(job, capacity)
		if !ok {
			if retryCap > 0 {
				next := retryCap
				if capacity*2 > next {
					next = capacity * 2
				}
				if next >= MaxCompletionObservedPIDs {
					return unknownCompletion(ObservationWindowsJobProcessIDList)
				}
				capacity = next
				continue
			}
			return unknownCompletion(ObservationWindowsJobProcessIDList)
		}
		if assigned == len(pids) && assigned < MaxCompletionObservedPIDs {
			return completionFromPIDs(ObservationWindowsJobProcessIDList, pids)
		}
		next := assigned
		if capacity > next {
			next = capacity
		}
		if next >= MaxCompletionObservedPIDs {
			return unknownCompletion(ObservationWindowsJobProcessIDList)
		}
		capacity = next
	}
	return unknownCompletion(ObservationWindowsJobProcessIDList)
}

type windowsContainmentGuard struct {
	process     windows.Handle
	job         windows.Handle
	id          ContainmentIdentity
	reliability string
	boundary    string
	finalized   bool
}

func (g *windowsContainmentGuard) identity() ContainmentIdentity {
	return g.id
}

func (g *windowsContainmentGuard) treeKillReliability() string {
	return g.reliability
}

func (g *windowsContainmentGuard) boundaryStrength() string {
	return g.boundary
}

func (g *windowsContainmentGuard) closeHandles() {
	if g.job != 0 {
		_ = windows.CloseHandle(g.job)
		g.job = 0
	}
	if g.process != 0 {
		_ = windows.CloseHandle(g.process)
		g.process = 0
	}
}

func (g *windowsContainmentGuard) validateOwnedProcess() error {
	if g.process == 0 || g.job == 0 {
		return syserror.InvalidArgument("owned process handle is unavailable; refusing containment operation")
	}
	pid, err := windows.GetProcessId(g.process)
	if err != nil || pid != g.id.PID {
		return syserror.InvalidArgument("owned child identity changed; refusing containment operation")
	}
	return nil
}

func (g *windowsContainmentGuard) tryComplete(cfg resolvedTerminateConfig) (*containmentOutcome, error) {
	if g.finalized {
		return nil, syserror.InvalidArgument("containment guard has already been finalized")
	}
	if err := g.validateOwnedProcess(); err != nil {
		return nil, err
	}
	ev, err := windows.WaitForSingleObject(g.process, 0)
	if err != nil {
		return nil, syserror.System("failed to observe contained child state: "+err.Error(), errnoCode(err))
	}
	switch ev {
	case windows.WAIT_OBJECT_0:
		return g.terminate(cfg)
	case uint32(windows.WAIT_TIMEOUT):
		return nil, nil
	default:
		return nil, syserror.System("failed to observe contained child state", 0)
	}
}

func (g *windowsContainmentGuard) waitProcessExit(timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		ev, err := windows.WaitForSingleObject(g.process, 0)
		if err != nil {
			return false, syserror.System("failed to observe contained child state: "+err.Error(), errnoCode(err))
		}
		if ev == windows.WAIT_OBJECT_0 {
			return true, nil
		}
		if ev != uint32(windows.WAIT_TIMEOUT) {
			return false, syserror.System("failed to observe contained child state", 0)
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		rem := time.Until(deadline)
		if rem > pollInterval {
			rem = pollInterval
		}
		time.Sleep(rem)
	}
}

func (g *windowsContainmentGuard) terminate(cfg resolvedTerminateConfig) (*containmentOutcome, error) {
	if g.finalized {
		return nil, syserror.InvalidArgument("containment guard has already been finalized")
	}
	if err := g.validateOwnedProcess(); err != nil {
		return nil, err
	}
	if err := windows.TerminateJobObject(g.job, 1); err != nil {
		return nil, syserror.System("TerminateJobObject failed: "+err.Error(), errnoCode(err))
	}

	exited, err := g.waitProcessExit(time.Duration(cfg.killTimeoutMS) * time.Millisecond) // #nosec G115 -- killTimeoutMS bounded by MaxDurationMS
	if err != nil {
		return nil, err
	}
	completion := observeWindowsJobCompletion(g.job)

	warnings := make([]string, 0)
	if !exited {
		warnings = append(warnings, "Timed out waiting to reap contained child")
	} else {
		g.finalized = true
		g.closeHandles()
	}

	return &containmentOutcome{
		identity:            g.id,
		pgid:                nil,
		signalSent:          nil,
		killSignal:          nil,
		escalated:           false,
		exited:              exited,
		timedOut:            !exited,
		treeKillReliability: g.reliability,
		boundaryStrength:    g.boundary,
		completion:          completion,
		warnings:            warnings,
	}, nil
}

func (g *windowsContainmentGuard) dropGuard() {
	if !g.finalized && g.job != 0 && g.process != 0 {
		_ = windows.TerminateJobObject(g.job, 1)
		_, _ = g.waitProcessExit(2 * time.Second)
	}
	g.finalized = true
	g.closeHandles()
}

func prepareWindowsStdioHandle(pipeWriter *os.File, forRead bool) (windows.Handle, error) {
	if pipeWriter == nil {
		return openInheritableNul(forRead)
	}
	var dup windows.Handle
	cur := windows.CurrentProcess()
	err := windows.DuplicateHandle(
		cur,
		windows.Handle(pipeWriter.Fd()),
		cur,
		&dup,
		0,
		true, // bInheritHandle = TRUE on duplicate only
		windows.DUPLICATE_SAME_ACCESS,
	)
	runtime.KeepAlive(pipeWriter)
	// Close the caller's pipe writer immediately so only the inheritable
	// duplicate (closed right after CreateProcessW) and the child hold write ends.
	_ = pipeWriter.Close()
	if err != nil {
		return 0, err
	}
	return dup, nil
}

type windowsSuspendedSpawnReq struct {
	program  string
	args     []string
	cwd      string
	envClear bool
	env      map[string]string
	stdoutW  *os.File
	stderrW  *os.File
}

type windowsSuspendedSpawnResult struct {
	process windows.Handle
	job     windows.Handle
	id      ContainmentIdentity
}

// spawnWindowsSuspendedInJob creates a Windows child process suspended, assigns
// it to a prepared non-breakaway KILL_ON_JOB_CLOSE Job Object, verifies
// membership via IsProcessInJob, captures ContainmentIdentity, checks context
// cancellation immediately before resuming, and resumes the primary thread once.
//
// Note: CreateProcessW(CREATE_SUSPENDED) followed by AssignProcessToJobObject
// is not crash-atomic if the parent dies between the two calls.
//
// On error, it always closes all temporary handles (including req.stdoutW /
// req.stderrW if provided) and returns a non-nil *TimeoutResult carrying exact
// ChildState (not_started or indeterminate), Identity (when a child was created),
// and Completion (when indeterminate).
func spawnWindowsSuspendedInJob(ctx context.Context, req windowsSuspendedSpawnReq) (*windowsSuspendedSpawnResult, *TimeoutResult, error) {
	closeWriters := func() {
		if req.stdoutW != nil {
			_ = req.stdoutW.Close()
			req.stdoutW = nil
		}
		if req.stderrW != nil {
			_ = req.stderrW.Close()
			req.stderrW = nil
		}
	}
	notStarted := func(id *ContainmentIdentity, err error) (*windowsSuspendedSpawnResult, *TimeoutResult, error) {
		closeWriters()
		return nil, &TimeoutResult{
			ChildState: ChildStateNotStarted,
			Identity:   id,
		}, err
	}

	if ctx != nil && ctx.Err() != nil {
		return notStarted(nil, ctx.Err())
	}

	var cwdNul []uint16
	var err error
	if req.cwd != "" {
		cwdNul, err = encodeUTF16Nul(req.cwd)
		if err != nil {
			return notStarted(nil, err)
		}
	}

	var baseEnv [][2]string
	if !req.envClear {
		baseEnv = parentEnvPairsWindows()
	}
	envBlock, effectivePath, err := buildWindowsEnvBlockUTF16(baseEnv, req.env)
	if err != nil {
		return notStarted(nil, err)
	}

	resolvedProg, err := resolveWindowsProgram(req.program, req.cwd, effectivePath)
	if err != nil {
		return notStarted(nil, err)
	}

	argsUTF16 := make([][]uint16, 0, len(req.args))
	for _, arg := range req.args {
		argsUTF16 = append(argsUTF16, encodeUTF16(arg))
	}

	var appNameNul []uint16
	var cmdLine []uint16
	if isBatchFileUTF16(resolvedProg) {
		cmdExe, cmdErr := resolveCmdExe()
		if cmdErr != nil {
			return notStarted(nil, cmdErr)
		}
		cmdLine, err = buildWindowsBatCommandLineUTF16(cmdExe, resolvedProg, argsUTF16)
		if err != nil {
			return notStarted(nil, err)
		}
		appNameNul = append(append([]uint16(nil), cmdExe...), 0)
	} else {
		cmdLine, err = buildWindowsCommandLineUTF16(resolvedProg, argsUTF16)
		if err != nil {
			return notStarted(nil, err)
		}
		appNameNul = append(append([]uint16(nil), resolvedProg...), 0)
	}

	// Prepare non-breakaway KILL_ON_JOB_CLOSE Job BEFORE creating the process.
	job, err := callWindowsCreateJob()
	if err != nil {
		return notStarted(nil, err)
	}

	// Serialize temporary inheritable stdio handle creation and CreateProcessW
	// with PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
	var pi windows.ProcessInformation
	createErr := func() error {
		windowsSpawnInheritLock.Lock()
		defer windowsSpawnInheritLock.Unlock()

		stdinH, sErr := openInheritableNul(true)
		if sErr != nil {
			return syserror.SpawnFailed("stdin setup failed: " + sErr.Error())
		}
		defer func() { _ = windows.CloseHandle(stdinH) }()

		outW := req.stdoutW
		req.stdoutW = nil
		stdoutH, sErr := prepareWindowsStdioHandle(outW, false)
		if sErr != nil {
			return syserror.SpawnFailed("stdout setup failed: " + sErr.Error())
		}
		defer func() { _ = windows.CloseHandle(stdoutH) }()

		errW := req.stderrW
		req.stderrW = nil
		stderrH, sErr := prepareWindowsStdioHandle(errW, false)
		if sErr != nil {
			return syserror.SpawnFailed("stderr setup failed: " + sErr.Error())
		}
		defer func() { _ = windows.CloseHandle(stderrH) }()

		attrList, aErr := windows.NewProcThreadAttributeList(1)
		if aErr != nil {
			return syserror.SpawnFailed("PROC_THREAD_ATTRIBUTE_HANDLE_LIST init failed: " + aErr.Error())
		}
		defer attrList.Delete()

		inheritedHandles := [3]windows.Handle{stdinH, stdoutH, stderrH}
		if uErr := attrList.Update(
			windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
			unsafe.Pointer(&inheritedHandles[0]), // #nosec G103 -- required by UpdateProcThreadAttribute
			unsafe.Sizeof(inheritedHandles),
		); uErr != nil {
			return syserror.SpawnFailed("PROC_THREAD_ATTRIBUTE_HANDLE_LIST update failed: " + uErr.Error())
		}

		var startup windows.StartupInfoEx
		startup.StartupInfo.Cb = uint32(unsafe.Sizeof(startup))
		startup.StartupInfo.Flags = windows.STARTF_USESTDHANDLES
		startup.StartupInfo.StdInput = stdinH
		startup.StartupInfo.StdOutput = stdoutH
		startup.StartupInfo.StdErr = stderrH
		startup.ProcThreadAttributeList = attrList.List()

		var cwdPtr *uint16
		if len(cwdNul) > 0 {
			cwdPtr = &cwdNul[0]
		}

		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}

		const creationFlags = windows.CREATE_SUSPENDED |
			windows.CREATE_UNICODE_ENVIRONMENT |
			windows.EXTENDED_STARTUPINFO_PRESENT

		cpErr := windows.CreateProcess(
			&appNameNul[0],
			&cmdLine[0],
			nil,
			nil,
			true,
			creationFlags,
			&envBlock[0],
			cwdPtr,
			&startup.StartupInfo,
			&pi,
		)
		runtime.KeepAlive(inheritedHandles)
		runtime.KeepAlive(attrList)
		runtime.KeepAlive(envBlock)
		runtime.KeepAlive(cwdNul)
		runtime.KeepAlive(appNameNul)
		runtime.KeepAlive(cmdLine)
		if cpErr != nil {
			return mapSpawnError(req.program, cpErr)
		}
		return nil
	}()
	if createErr != nil {
		_ = windows.CloseHandle(job)
		return notStarted(nil, createErr)
	}

	cleanupSuspended := func(cause error, id *ContainmentIdentity) (*windowsSuspendedSpawnResult, *TimeoutResult, error) {
		reapErr := callTerminateAndReapSuspended(pi.Process)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(job)
		if reapErr != nil {
			unknown := unknownCompletion(ObservationWindowsJobProcessIDList)
			res := &TimeoutResult{
				ChildState: ChildStateIndeterminate,
				Identity:   id,
				Completion: &unknown,
			}
			sysErr := syserror.System(
				fmt.Sprintf("%v (suspended child cleanup unconfirmed: %v)", cause, reapErr),
				errnoCode(reapErr),
			)
			return nil, res, sysErr
		}
		return nil, &TimeoutResult{
			ChildState: ChildStateNotStarted,
			Identity:   id,
		}, cause
	}

	if pi.ProcessId == 0 || pi.ProcessId > MaxSafePID {
		return cleanupSuspended(syserror.SpawnFailed("child_pid is outside [1, MaxSafePID]"), nil)
	}

	// Capture diagnostic identity while still suspended so even a pre-resume abort
	// preserves evidence that a suspended process was created and reaped.
	id := captureWindowsContainmentIdentity(pi.Process, pi.ProcessId)
	idCopy := id

	// Assign suspended process to the prepared Job and verify membership
	// before resuming the primary thread.
	if err := callWindowsAssignProcessToJob(job, pi.Process); err != nil {
		return cleanupSuspended(syserror.GroupCreationFailed("AssignProcessToJobObject failed: "+err.Error()), &idCopy)
	}
	inJob, err := callWindowsIsProcessInJob(pi.Process, job)
	if err != nil {
		return cleanupSuspended(syserror.GroupCreationFailed("IsProcessInJob failed: "+err.Error()), &idCopy)
	}
	if !inJob {
		return cleanupSuspended(syserror.GroupCreationFailed("exact suspended child is not a member of the prepared Job"), &idCopy)
	}

	// Re-check caller cancellation immediately before resuming user execution.
	if ctx != nil && ctx.Err() != nil {
		return cleanupSuspended(ctx.Err(), &idCopy)
	}

	// Resume the primary thread exactly once now that containment is verified.
	prevSuspend, err := callWindowsResumeThread(pi.Thread)
	if err != nil || prevSuspend == winSuspendCountError {
		cause := syserror.System("ResumeThread failed for suspended child", errnoCode(err))
		if err != nil {
			cause = syserror.System("ResumeThread failed for suspended child: "+err.Error(), errnoCode(err))
		}
		return cleanupSuspended(cause, &idCopy)
	}
	if prevSuspend != 1 {
		var comp ContainmentCompletion
		if tErr := callWindowsTerminateJob(job, 1); tErr != nil {
			_ = windows.CloseHandle(job)
			comp = unknownCompletion(ObservationWindowsJobProcessIDList)
		} else {
			ev, wErr := windows.WaitForSingleObject(pi.Process, suspendedCleanupWaitMS)
			comp = observeWindowsJobCompletion(job)
			_ = windows.CloseHandle(job)
			if wErr != nil || ev != windows.WAIT_OBJECT_0 {
				if comp.Status == "empty" {
					comp = unknownCompletion(ObservationWindowsJobProcessIDList)
				}
				_ = windows.CloseHandle(pi.Thread)
				_ = windows.CloseHandle(pi.Process)
				res := &TimeoutResult{
					ChildState: ChildStateIndeterminate,
					Identity:   &idCopy,
					Completion: &comp,
				}
				sysErr := syserror.System(
					fmt.Sprintf("unexpected suspend count %d when resuming contained child (cleanup unconfirmed)", prevSuspend),
					errnoCode(wErr),
				)
				return nil, res, sysErr
			}
		}
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
		return nil, &TimeoutResult{
			ChildState: ChildStateIndeterminate,
			Identity:   &idCopy,
			Completion: &comp,
		}, syserror.System(fmt.Sprintf("unexpected suspend count %d when resuming contained child", prevSuspend), 0)
	}
	_ = windows.CloseHandle(pi.Thread)

	return &windowsSuspendedSpawnResult{
		process: pi.Process,
		job:     job,
		id:      id,
	}, nil, nil
}

func managedSpawn(req SpawnContainedConfig) (uint64, error) {
	terminateCfg, err := validateSpawnRequest(req)
	if err != nil {
		return 0, err
	}

	slotIndex, generation, err := allocateSlot()
	if err != nil {
		return 0, err
	}
	token := packToken(slotIndex, generation)

	var cwdStr string
	if req.Cwd != nil {
		cwdStr = *req.Cwd
	}
	spawned, _, err := spawnWindowsSuspendedInJob(nil, windowsSuspendedSpawnReq{
		program:  req.Argv[0],
		args:     req.Argv[1:],
		cwd:      cwdStr,
		envClear: req.EnvClear,
		env:      req.Env,
	})
	if err != nil {
		recycleUnusedSlot(slotIndex, generation)
		return 0, err
	}

	guard := &windowsContainmentGuard{
		process:     spawned.process,
		job:         spawned.job,
		id:          spawned.id,
		reliability: ReliabilityGuaranteed,
		boundary:    BoundaryKernelEnforcedJob,
	}

	var deadlineAt time.Time
	cancel := &atomic.Bool{}
	if req.ExecutionTimeoutMS != nil {
		deadlineAt = time.Now().Add(time.Duration(*req.ExecutionTimeoutMS) * time.Millisecond) // #nosec G115 -- ExecutionTimeoutMS bounded by MaxDurationMS
	}

	slot := &getRegistry().slots[slotIndex]
	slot.mu.Lock()
	if slot.data.generation != generation || slot.data.state != slotEmpty {
		slot.mu.Unlock()
		guard.dropGuard()
		return 0, syserror.Internal("containment slot changed before spawn insert")
	}
	idCopy := guard.identity()
	slot.data.identity = &idCopy
	slot.data.reliability = guard.treeKillReliability()
	slot.data.boundary = guard.boundaryStrength()
	slot.data.terminateConfig = terminateCfg
	slot.data.leaderStatus = leaderRunning
	slot.data.outcome = nil
	slot.data.deadlineCancel = cancel
	slot.data.deadlineAt = deadlineAt
	slot.data.guard = guard
	slot.data.state = slotActive
	slot.mu.Unlock()

	if !deadlineAt.IsZero() {
		startDeadlineMonitor(token, deadlineAt, cancel)
	}

	return token, nil
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, syserror.GroupCreationFailed("CreateJobObjectW failed: " + err.Error())
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	var pinner runtime.Pinner
	pinner.Pin(&info)
	defer pinner.Unpin()
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), // #nosec G103 -- pinned buffer required by SetInformationJobObject syscall signature
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, syserror.GroupCreationFailed("SetInformationJobObject failed: " + err.Error())
	}
	return job, nil
}

func runWithTimeoutImpl(ctx context.Context, command string, args []string, timeout time.Duration, config TimeoutConfig) (*TimeoutResult, error) {
	if config.Grouping == GroupByDefault {
		return runWindowsContainedWithTimeout(ctx, command, args, timeout, config)
	}
	return runWindowsForegroundWithTimeout(ctx, command, args, timeout, config)
}

func runWindowsContainedWithTimeout(ctx context.Context, command string, args []string, timeout time.Duration, config TimeoutConfig) (*TimeoutResult, error) {
	pipes, err := createBoundedPipes(config)
	if err != nil {
		return &TimeoutResult{ChildState: ChildStateNotStarted}, err
	}

	outW := pipes.stdoutW
	errW := pipes.stderrW
	pipes.stdoutW = nil
	pipes.stderrW = nil

	spawned, errRes, err := spawnWindowsSuspendedInJob(ctx, windowsSuspendedSpawnReq{
		program:  command,
		args:     args,
		cwd:      config.Cwd,
		envClear: config.EnvClear,
		env:      config.Env,
		stdoutW:  outW,
		stderrW:  errW,
	})
	if err != nil {
		pipes.closeAll()
		return errRes, err
	}

	pipes.startCollectors(config)

	ops := windowsContainedLoopOps{
		waitProcess: func(timeoutMS uint32) (winWaitOutcome, error) {
			ev, wErr := windows.WaitForSingleObject(spawned.process, timeoutMS)
			if wErr != nil {
				return winWaitError, syserror.System("WaitForSingleObject failed: "+wErr.Error(), errnoCode(wErr))
			}
			switch ev {
			case windows.WAIT_OBJECT_0:
				return winWaitSignaled, nil
			case uint32(windows.WAIT_TIMEOUT):
				return winWaitTimeout, nil
			default:
				return winWaitError, syserror.System(fmt.Sprintf("WaitForSingleObject returned unexpected status %d", ev), 0)
			}
		},
		getExitCode: func() (uint32, error) {
			var code uint32
			if gErr := windows.GetExitCodeProcess(spawned.process, &code); gErr != nil {
				return 0, syserror.System("GetExitCodeProcess failed: "+gErr.Error(), errnoCode(gErr))
			}
			return code, nil
		},
		terminateJob: func() error {
			return callWindowsTerminateJob(spawned.job, 1)
		},
		observeJob: func() ContainmentCompletion {
			return observeWindowsJobCompletion(spawned.job)
		},
		closeJob: func() error {
			return windows.CloseHandle(spawned.job)
		},
		terminateProcess: func() error {
			return windows.TerminateProcess(spawned.process, 1)
		},
		closeProcess: func() error {
			return windows.CloseHandle(spawned.process)
		},
	}

	return runWindowsContainedLoop(ctx, timeout, 2*time.Second, config, spawned.id, pipes, ops)
}

func runWindowsForegroundWithTimeout(ctx context.Context, command string, args []string, timeout time.Duration, config TimeoutConfig) (*TimeoutResult, error) {
	cmd := exec.Command(command, args...) // #nosec G204 -- timeout runner intentionally executes caller-supplied command and args without a shell
	if config.Cwd != "" {
		cmd.Dir = config.Cwd
	}
	if env := buildCmdEnv(config.EnvClear, config.Env); env != nil {
		cmd.Env = env
	}

	pipes, err := attachBoundedPipes(cmd, config)
	if err != nil {
		return &TimeoutResult{ChildState: ChildStateNotStarted}, err
	}

	if err := cmd.Start(); err != nil {
		pipes.closeAll()
		return &TimeoutResult{ChildState: ChildStateNotStarted}, mapSpawnError(command, err)
	}
	pipes.startCollectors(config)

	rawPID := cmd.Process.Pid
	if rawPID <= 0 || int64(rawPID) > int64(MaxSafePID) {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		pipes.abortCollectors()
		return &TimeoutResult{ChildState: ChildStateStarted}, syserror.SpawnFailed("child_pid is outside [1, MaxSafePID]")
	}

	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-waitDone:
		if waitErr != nil {
			var exitErr *exec.ExitError
			if !errors.As(waitErr, &exitErr) {
				pipes.abortCollectors()
				return &TimeoutResult{ChildState: ChildStateStarted}, syserror.System("wait failed: "+waitErr.Error(), errnoCode(waitErr))
			}
		}
		code := 0
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		}
		res := &TimeoutResult{
			SchemaID:   TimeoutResultSchemaID,
			Status:     "completed",
			ExitCode:   &code,
			ChildState: ChildStateStarted,
		}
		pipes.drainInto(res, config.PipeDrainTimeout)
		return res, nil

	case <-timer.C:
	case <-ctx.Done():
	}

	_ = cmd.Process.Kill()
	waitBounded(waitDone, 2*time.Second)

	sigSent := config.Signal
	escalated := false
	reliability := ReliabilityBestEffort
	res := &TimeoutResult{
		SchemaID:            TimeoutResultSchemaID,
		Status:              "timed_out",
		SignalSent:          &sigSent,
		Escalated:           &escalated,
		TreeKillReliability: &reliability,
		ChildState:          ChildStateStarted,
	}
	pipes.drainInto(res, config.PipeDrainTimeout)
	return res, nil
}

func waitBounded(ch <-chan struct{}, d time.Duration) bool {
	if ch == nil {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	}
}

func isProcessLive(pid uint32) (bool, error) {
	if pid == 0 || pid > MaxSafePID {
		return false, syserror.InvalidArgument("pid must be in 1..=2147483647")
	}
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE
	h, err := windows.OpenProcess(access, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, nil
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return false, syserror.PermissionDenied(pid, "liveness probe")
		}
		return false, syserror.System("OpenProcess failed: "+err.Error(), errnoCode(err))
	}
	defer func() { _ = windows.CloseHandle(h) }()

	ev, wErr := windows.WaitForSingleObject(h, 0)
	if wErr != nil {
		return false, syserror.System("WaitForSingleObject failed: "+wErr.Error(), errnoCode(wErr))
	}
	switch ev {
	case windows.WAIT_OBJECT_0:
		return false, nil
	case uint32(windows.WAIT_TIMEOUT):
		return true, nil
	default:
		return false, syserror.System("WaitForSingleObject failed", 0)
	}
}

func waitForPIDExit(pid uint32, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		live, err := isProcessLive(pid)
		if err != nil {
			if syserror.IsCode(err, syserror.ErrNotFound) {
				return true, nil
			}
			return false, err
		}
		if !live {
			return true, nil
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		rem := time.Until(deadline)
		if rem > pollInterval {
			rem = pollInterval
		}
		time.Sleep(rem)
	}
}

func terminateTreeImpl(pid uint32, cfg resolvedTerminateConfig) (*TerminateTreeResult, error) {
	warnings := []string{
		"PID-only termination has no Job handle; terminating the target process only",
	}

	if err := signal.Kill(pid, int(cfg.signal)); err != nil {
		return nil, err
	}

	waitTimeout := time.Duration(cfg.graceTimeoutMS+cfg.killTimeoutMS) * time.Millisecond // #nosec G115 -- graceTimeoutMS and killTimeoutMS bounded by MaxDurationMS
	exited, err := waitForPIDExit(pid, waitTimeout)
	if err != nil {
		return nil, err
	}
	if !exited {
		warnings = append(warnings, "Timed out waiting for process to exit after TerminateProcess")
	}

	return &TerminateTreeResult{
		SchemaID:            TerminateTreeResultSchemaID,
		Timestamp:           nowRFC3339(),
		Platform:            currentPlatform(),
		PID:                 pid,
		SignalSent:          cfg.signal,
		Escalated:           false,
		Exited:              exited,
		TimedOut:            !exited,
		TreeKillReliability: ReliabilityBestEffort,
		Warnings:            warnings,
	}, nil
}
