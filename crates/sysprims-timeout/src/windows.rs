//! Windows implementation of timeout with Job Objects.
//!
//! Uses Job Objects with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` to ensure
//! all processes in the job are terminated when the job handle is closed.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::ptr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, SearchPathW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessId, InitializeProcThreadAttributeList, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use sysprims_core::{SysprimsError, SysprimsResult};

use crate::windows_cmd::{
    build_bat_command_line_utf16, build_command_line_utf16, build_env_block_utf16,
    is_batch_file_utf16,
};
use crate::{
    capture_containment_identity, completion_from_pids, extract_os_error, unknown_completion,
    ContainedChild, ContainedSpawnError, ContainedSpawnSpec, ContainedStdio,
    ContainmentAdoptionError, ContainmentBoundaryStrength, ContainmentChild,
    ContainmentCompletionEvidence, ContainmentGuard, ContainmentObservation, ContainmentOutcome,
    ContainmentSpawnError, GroupingMode, SpawnInGroupConfig, SpawnInGroupResult,
    TerminateTreeConfig, TimeoutConfig, TimeoutOutcome, TreeKillReliability,
    MAX_COMPLETION_OBSERVATION_RETRIES, MAX_COMPLETION_OBSERVED_PIDS,
};

/// Polling interval for checking if child has exited.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// A prepared non-breakaway Windows Job that has not yet acquired a process.
///
/// Preparation configures `KILL_ON_JOB_CLOSE` before process creation. This
/// value is single-use: assignment consumes it and either produces a sealed
/// receipt or closes the Job.
pub struct PreparedWindowsJob {
    job: OwnedHandle,
}

/// Sealed evidence that one exact process was assigned to a prepared Job.
///
/// The receipt is opaque and single-use. Dropping it closes the Job, which is a
/// termination action for an assigned process.
pub struct WindowsJobReceipt {
    job: OwnedHandle,
    process_handle: usize,
    process_id: u32,
}

impl PreparedWindowsJob {
    pub fn new() -> SysprimsResult<Self> {
        let job = create_job_object()?;
        Ok(Self {
            // SAFETY: create_job_object returned a fresh owned Job handle.
            job: unsafe { OwnedHandle::from_raw_handle(job) },
        })
    }

    /// Assign and verify the exact still-suspended process.
    ///
    /// This is the only assignment operation on a prepared Job. The Job is
    /// consumed even on failure, so callers cannot retry assignment or weaken
    /// policy after an error.
    ///
    /// # Safety
    ///
    /// `process` must be the live process handle returned by the adapter's one
    /// suspended `CreateProcessW` call. The primary thread must not have been
    /// resumed, and the adapter must retain ownership of both handles until the
    /// receipt is consumed with that same child.
    pub unsafe fn assign_process(self, process: RawHandle) -> SysprimsResult<WindowsJobReceipt> {
        let process = process as HANDLE;
        if process.is_null() || process == INVALID_HANDLE_VALUE {
            return Err(SysprimsError::invalid_argument(
                "suspended child process handle is invalid",
            ));
        }
        let process_id = GetProcessId(process);
        if process_id == 0 {
            return Err(last_system_error("GetProcessId failed"));
        }
        let job = self.job.as_raw_handle() as HANDLE;
        if AssignProcessToJobObject(job, process) == 0 {
            return Err(last_group_error("AssignProcessToJobObject failed"));
        }
        let mut member = 0;
        if IsProcessInJob(process, job, &mut member) == 0 {
            return Err(last_group_error("IsProcessInJob failed"));
        }
        if member == 0 {
            return Err(SysprimsError::group_creation_failed(
                "exact suspended child is not a member of the prepared Job",
            ));
        }

        Ok(WindowsJobReceipt {
            job: self.job,
            process_handle: process as usize,
            process_id,
        })
    }
}

fn last_system_error(operation: &str) -> SysprimsError {
    SysprimsError::system(
        operation,
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    )
}

fn last_group_error(operation: &str) -> SysprimsError {
    let error = std::io::Error::last_os_error();
    SysprimsError::group_creation_failed(format!("{operation}: {error}"))
}

/// Creation-owned Windows child process holding an owned `HANDLE`.
#[derive(Debug)]
pub(crate) struct WindowsContainedChild {
    process: OwnedHandle,
    pid: u32,
    cached_status: Option<ExitStatus>,
}

impl WindowsContainedChild {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn raw_process_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }

    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        if let Some(status) = self.cached_status {
            return Ok(Some(status));
        }
        let handle = self.process.as_raw_handle() as HANDLE;
        match unsafe { WaitForSingleObject(handle, 0) } {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.cached_status = Some(status);
                Ok(Some(status))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    pub(crate) fn wait(&mut self) -> std::io::Result<ExitStatus> {
        if let Some(status) = self.cached_status {
            return Ok(status);
        }
        let handle = self.process.as_raw_handle() as HANDLE;
        match unsafe { WaitForSingleObject(handle, INFINITE) } {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let status = ExitStatus::from_raw(code);
                self.cached_status = Some(status);
                Ok(status)
            }
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

/// RAII wrapper for a Win32 `PROC_THREAD_ATTRIBUTE_LIST`.
struct ProcThreadAttributeList {
    _buffer: Vec<usize>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl ProcThreadAttributeList {
    fn new_with_handle_list(handles: &mut [HANDLE]) -> std::io::Result<Self> {
        let mut byte_size: usize = 0;
        let ok =
            unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut byte_size) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                return Err(err);
            }
        }
        let word_len = byte_size.div_ceil(std::mem::size_of::<usize>()).max(1);
        let mut buffer = vec![0usize; word_len];
        let list_ptr = buffer.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut byte_size) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let list = Self {
            _buffer: buffer,
            ptr: list_ptr,
        };
        let handles_bytes = std::mem::size_of_val(handles);
        if unsafe {
            UpdateProcThreadAttribute(
                list.ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_mut_ptr() as *const _,
                handles_bytes,
                ptr::null_mut(),
                ptr::null(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(list)
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.ptr
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was initialized by `InitializeProcThreadAttributeList`
        // and its backing `_buffer` is still alive during `drop`.
        unsafe {
            DeleteProcThreadAttributeList(self.ptr);
        }
    }
}

fn os_str_to_utf16(s: &OsStr) -> Vec<u16> {
    s.encode_wide().collect()
}

fn os_str_to_utf16_nul(s: &OsStr) -> SysprimsResult<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(SysprimsError::invalid_argument(
            "value must not contain interior NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn search_path_w(
    search_path: Option<&[u16]>,
    file_name: &[u16],
    ext: Option<&[u16]>,
) -> Option<Vec<u16>> {
    let sp = search_path.map_or(ptr::null(), |s| s.as_ptr());
    let ex = ext.map_or(ptr::null(), |e| e.as_ptr());
    let needed = unsafe {
        SearchPathW(
            sp,
            file_name.as_ptr(),
            ex,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let written = unsafe {
        SearchPathW(
            sp,
            file_name.as_ptr(),
            ex,
            buf.len() as u32,
            buf.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    if written == 0 || (written as usize) >= buf.len() {
        return None;
    }
    buf.truncate(written as usize);
    Some(buf)
}

/// Serializes the brief window where temporary stdio handles are marked
/// inheritable for `CreateProcessW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`,
/// preventing concurrent `spawn_contained_spec` calls from exposing handles.
static WINDOWS_SPAWN_INHERIT_LOCK: Mutex<()> = Mutex::new(());

fn absolutize_windows_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn resolve_windows_program(
    program: &OsStr,
    cwd: Option<&Path>,
    effective_path: Option<&OsStr>,
) -> Result<Vec<u16>, ContainedSpawnError> {
    let prog_wide = os_str_to_utf16(program);
    if prog_wide.is_empty() {
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::invalid_argument("program must not be empty"),
            os_error: None,
        });
    }
    if prog_wide.contains(&0) {
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::invalid_argument("program must not contain interior NUL"),
            os_error: None,
        });
    }
    let has_sep = prog_wide
        .iter()
        .any(|&c| c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16);

    if has_sep {
        let candidate = match cwd {
            Some(dir) if !Path::new(program).is_absolute() => dir.join(program),
            _ => PathBuf::from(program),
        };
        let resolved = if candidate.is_file() {
            absolutize_windows_path(&candidate)
        } else if candidate.extension().is_none() {
            let mut with_exe = candidate.as_os_str().to_os_string();
            with_exe.push(".exe");
            let exe_path = PathBuf::from(&with_exe);
            if exe_path.is_file() {
                absolutize_windows_path(&exe_path)
            } else {
                absolutize_windows_path(&candidate)
            }
        } else {
            absolutize_windows_path(&candidate)
        };
        return Ok(os_str_to_utf16(resolved.as_os_str()));
    }

    // Bare program name: search ONLY the explicit effective PATH (never fall
    // back to ambient SearchPathW(NULL) or CreateProcessW CWD lookup).
    let program_label = program.to_string_lossy().into_owned();
    let Some(path_val) = effective_path.filter(|p| !p.is_empty()) else {
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::not_found_command(&program_label),
            os_error: Some(ERROR_FILE_NOT_FOUND as i32),
        });
    };
    let path_nul =
        os_str_to_utf16_nul(path_val).map_err(|error| ContainedSpawnError::NotStarted {
            os_error: extract_os_error(&error),
            error,
        })?;
    let mut file_nul = prog_wide;
    file_nul.push(0);
    let exe_ext: Vec<u16> = ".exe\0".encode_utf16().collect();

    if let Some(found) = search_path_w(Some(&path_nul), &file_nul, Some(&exe_ext)) {
        return Ok(found);
    }

    Err(ContainedSpawnError::NotStarted {
        error: SysprimsError::not_found_command(&program_label),
        os_error: Some(ERROR_FILE_NOT_FOUND as i32),
    })
}

fn resolve_cmd_exe() -> Result<Vec<u16>, ContainedSpawnError> {
    let needed = unsafe { GetSystemDirectoryW(ptr::null_mut(), 0) };
    if needed == 0 {
        let io_err = std::io::Error::last_os_error();
        let os_error = io_err.raw_os_error();
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::system(
                format!("GetSystemDirectoryW failed while locating cmd.exe: {io_err}"),
                os_error.unwrap_or(0),
            ),
            os_error,
        });
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let written = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if written == 0 || (written as usize) >= buf.len() {
        let io_err = std::io::Error::last_os_error();
        let os_error = io_err.raw_os_error();
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::system(
                format!("GetSystemDirectoryW failed while locating cmd.exe: {io_err}"),
                os_error.unwrap_or(0),
            ),
            os_error,
        });
    }
    buf.truncate(written as usize);
    let sys_dir = PathBuf::from(<OsString as std::os::windows::ffi::OsStringExt>::from_wide(
        &buf,
    ));
    let cmd_path = sys_dir.join("cmd.exe");
    if !cmd_path.is_file() {
        return Err(ContainedSpawnError::NotStarted {
            error: SysprimsError::not_found_command("cmd.exe"),
            os_error: Some(ERROR_FILE_NOT_FOUND as i32),
        });
    }
    Ok(os_str_to_utf16(cmd_path.as_os_str()))
}

fn open_inheritable_nul(for_read: bool) -> std::io::Result<OwnedHandle> {
    let nul_path: Vec<u16> = "NUL\0".encode_utf16().collect();
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let access = if for_read {
        GENERIC_READ
    } else {
        GENERIC_WRITE
    };
    let handle = unsafe {
        CreateFileW(
            nul_path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `CreateFileW` returned a fresh owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle as RawHandle) })
}

fn prepare_stdio_handle(stdio: ContainedStdio, for_read: bool) -> std::io::Result<OwnedHandle> {
    match stdio {
        ContainedStdio::Null => open_inheritable_nul(for_read),
        ContainedStdio::Pipe(writer) => {
            let mut dup: HANDLE = ptr::null_mut();
            let current = unsafe { GetCurrentProcess() };
            let ok = unsafe {
                DuplicateHandle(
                    current,
                    writer.as_raw_handle() as HANDLE,
                    current,
                    &mut dup,
                    0,
                    1, // bInheritHandle = TRUE on the duplicate only
                    DUPLICATE_SAME_ACCESS,
                )
            };
            // Drop the caller's PipeWriter immediately so parent write end closes.
            drop(writer);
            if ok == 0 || dup.is_null() || dup == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `DuplicateHandle` returned a fresh owned handle.
            Ok(unsafe { OwnedHandle::from_raw_handle(dup as RawHandle) })
        }
    }
}

/// Terminate and reap a process that is still suspended (never executed).
/// Returns `Ok(())` when termination and exit-wait both succeed.
fn terminate_and_reap_suspended(process: &OwnedHandle) -> std::io::Result<()> {
    let handle = process.as_raw_handle() as HANDLE;
    if unsafe { TerminateProcess(handle, 1) } == 0 {
        // If TerminateProcess failed, check whether the process already exited.
        if unsafe { WaitForSingleObject(handle, 0) } != WAIT_OBJECT_0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    match unsafe { WaitForSingleObject(handle, INFINITE) } {
        WAIT_OBJECT_0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

pub fn spawn_contained_spec_impl(
    spec: ContainedSpawnSpec,
) -> Result<ContainmentGuard<ContainedChild>, ContainedSpawnError> {
    let ContainedSpawnSpec {
        program,
        args,
        cwd,
        env_clear,
        env,
        stdin,
        stdout,
        stderr,
    } = spec;

    // Resolve effective PATH for program lookup when env overrides PATH.
    let effective_path: Option<OsString> = env
        .iter()
        .rev()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
        .map(|(_, v)| v.clone())
        .or_else(|| {
            if env_clear {
                None
            } else {
                std::env::var_os("PATH")
            }
        });

    let base_env: Vec<(Vec<u16>, Vec<u16>)> = if env_clear {
        Vec::new()
    } else {
        std::env::vars_os()
            .map(|(k, v)| (os_str_to_utf16(&k), os_str_to_utf16(&v)))
            .collect()
    };
    let override_env: Vec<(Vec<u16>, Vec<u16>)> = env
        .iter()
        .map(|(k, v)| (os_str_to_utf16(k), os_str_to_utf16(v)))
        .collect();
    let env_block = build_env_block_utf16(base_env, &override_env).map_err(|error| {
        ContainedSpawnError::NotStarted {
            os_error: extract_os_error(&error),
            error,
        }
    })?;

    let cwd_nul = match cwd.as_deref() {
        Some(dir) => Some(os_str_to_utf16_nul(dir.as_os_str()).map_err(|error| {
            ContainedSpawnError::NotStarted {
                os_error: extract_os_error(&error),
                error,
            }
        })?),
        None => None,
    };

    let program_label = program.to_string_lossy().into_owned();
    let resolved_prog =
        resolve_windows_program(&program, cwd.as_deref(), effective_path.as_deref())?;
    let args_wide: Vec<Vec<u16>> = args.iter().map(|a| os_str_to_utf16(a)).collect();

    let (app_name_nul, mut cmd_line) = if is_batch_file_utf16(&resolved_prog) {
        let cmd_exe = resolve_cmd_exe()?;
        let line = build_bat_command_line_utf16(&cmd_exe, &resolved_prog, &args_wide).map_err(
            |error| ContainedSpawnError::NotStarted {
                os_error: extract_os_error(&error),
                error,
            },
        )?;
        let mut app = cmd_exe;
        app.push(0);
        (app, line)
    } else {
        let line = build_command_line_utf16(&resolved_prog, &args_wide).map_err(|error| {
            ContainedSpawnError::NotStarted {
                os_error: extract_os_error(&error),
                error,
            }
        })?;
        let mut app = resolved_prog;
        app.push(0);
        (app, line)
    };

    // Prepare the non-breakaway KILL_ON_JOB_CLOSE Job BEFORE creating the process.
    let prepared = PreparedWindowsJob::new().map_err(|error| ContainedSpawnError::NotStarted {
        os_error: extract_os_error(&error),
        error,
    })?;

    // Serialize the brief window where temporary stdio handles are marked
    // inheritable for CreateProcessW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    let (created, pi, create_err) = {
        let _inherit_guard = WINDOWS_SPAWN_INHERIT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let stdin_handle = prepare_stdio_handle(stdin, true).map_err(|io_err| {
            let os_error = io_err.raw_os_error();
            ContainedSpawnError::NotStarted {
                error: SysprimsError::spawn_failed(
                    &program_label,
                    format!("stdin setup failed: {io_err}"),
                ),
                os_error,
            }
        })?;
        let stdout_handle = prepare_stdio_handle(stdout, false).map_err(|io_err| {
            let os_error = io_err.raw_os_error();
            ContainedSpawnError::NotStarted {
                error: SysprimsError::spawn_failed(
                    &program_label,
                    format!("stdout setup failed: {io_err}"),
                ),
                os_error,
            }
        })?;
        let stderr_handle = prepare_stdio_handle(stderr, false).map_err(|io_err| {
            let os_error = io_err.raw_os_error();
            ContainedSpawnError::NotStarted {
                error: SysprimsError::spawn_failed(
                    &program_label,
                    format!("stderr setup failed: {io_err}"),
                ),
                os_error,
            }
        })?;

        let mut inherited_handles = [
            stdin_handle.as_raw_handle() as HANDLE,
            stdout_handle.as_raw_handle() as HANDLE,
            stderr_handle.as_raw_handle() as HANDLE,
        ];
        let attr_list = ProcThreadAttributeList::new_with_handle_list(&mut inherited_handles)
            .map_err(|io_err| {
                let os_error = io_err.raw_os_error();
                ContainedSpawnError::NotStarted {
                    error: SysprimsError::spawn_failed(
                        &program_label,
                        format!("PROC_THREAD_ATTRIBUTE_HANDLE_LIST setup failed: {io_err}"),
                    ),
                    os_error,
                }
            })?;

        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = stdin_handle.as_raw_handle() as HANDLE;
        startup.StartupInfo.hStdOutput = stdout_handle.as_raw_handle() as HANDLE;
        startup.StartupInfo.hStdError = stderr_handle.as_raw_handle() as HANDLE;
        startup.lpAttributeList = attr_list.as_ptr();

        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let creation_flags =
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

        let created = unsafe {
            CreateProcessW(
                app_name_nul.as_ptr(),
                cmd_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1, // bInheritHandles = TRUE (restricted to PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
                creation_flags,
                env_block.as_ptr() as *const _,
                cwd_nul.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
                &startup.StartupInfo,
                &mut pi,
            )
        };
        let create_err = if created == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };

        // Close parent stdio duplicates while still holding the inherit lock.
        drop(attr_list);
        drop(stdin_handle);
        drop(stdout_handle);
        drop(stderr_handle);

        (created, pi, create_err)
    };

    if created == 0 {
        let io_err = create_err.unwrap_or_else(std::io::Error::last_os_error);
        let os_error = io_err.raw_os_error();
        let error = match os_error {
            Some(code)
                if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32 =>
            {
                SysprimsError::not_found_command(&program_label)
            }
            Some(code) if code == ERROR_ACCESS_DENIED as i32 => {
                SysprimsError::permission_denied_command(&program_label)
            }
            _ => SysprimsError::spawn_failed(&program_label, io_err.to_string()),
        };
        return Err(ContainedSpawnError::NotStarted { error, os_error });
    }

    // SAFETY: `CreateProcessW` succeeded and returned fresh owned handles.
    let process_handle = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as RawHandle) };
    let thread_handle = unsafe { OwnedHandle::from_raw_handle(pi.hThread as RawHandle) };
    let pid = pi.dwProcessId;

    // Assign and verify the still-suspended child in the prepared Job.
    let receipt = match unsafe { prepared.assign_process(process_handle.as_raw_handle()) } {
        Ok(receipt) => receipt,
        Err(error) => {
            let os_error =
                extract_os_error(&error).or_else(|| std::io::Error::last_os_error().raw_os_error());
            return match terminate_and_reap_suspended(&process_handle) {
                Ok(()) => Err(ContainedSpawnError::NotStarted { error, os_error }),
                Err(_) => Err(ContainedSpawnError::Indeterminate { error, os_error }),
            };
        }
    };

    let child = ContainedChild::from_windows(WindowsContainedChild {
        process: process_handle,
        pid,
        cached_status: None,
    });

    let mut guard = match contain_acquired_windows_job_impl(child, receipt) {
        Ok(guard) => guard,
        Err(adoption) => {
            let os_error = extract_os_error(&adoption.error);
            return match terminate_and_reap_suspended(&adoption.child.inner.process) {
                Ok(()) => Err(ContainedSpawnError::NotStarted {
                    error: adoption.error,
                    os_error,
                }),
                Err(_) => Err(ContainedSpawnError::Indeterminate {
                    error: adoption.error,
                    os_error,
                }),
            };
        }
    };

    // Resume the primary thread exactly once now that containment is verified.
    let prev_suspend = unsafe { ResumeThread(thread_handle.as_raw_handle() as HANDLE) };
    if prev_suspend == u32::MAX {
        let io_err = std::io::Error::last_os_error();
        let os_error = io_err.raw_os_error();
        let error = SysprimsError::system(
            format!("ResumeThread failed for suspended child: {io_err}"),
            os_error.unwrap_or(0),
        );
        // Thread was never resumed; terminate & reap via the owned process handle.
        let terminated = guard
            .child
            .as_ref()
            .map(|c| terminate_and_reap_suspended(&c.inner.process))
            .unwrap_or(Ok(()));
        guard.finalized = true;
        return match terminated {
            Ok(()) => Err(ContainedSpawnError::NotStarted { error, os_error }),
            Err(_) => Err(ContainedSpawnError::Indeterminate { error, os_error }),
        };
    }
    if prev_suspend != 1 {
        let error = SysprimsError::system(
            format!("unexpected suspend count {prev_suspend} when resuming contained child"),
            0,
        );
        // Drop guard (terminates Job) and report indeterminate because state was unexpected.
        drop(guard);
        return Err(ContainedSpawnError::Indeterminate {
            error,
            os_error: None,
        });
    }

    drop(thread_handle);
    Ok(guard)
}

pub fn spawn_contained_impl(
    command: Command,
) -> Result<ContainmentGuard<Child>, ContainmentSpawnError> {
    let _ = command;
    Err(ContainmentSpawnError::Spawn(SysprimsError::not_supported(
        "spawn_contained without create-suspended Job assignment",
        "windows; use adopt_contained for explicitly unproven post-spawn adoption",
    )))
}

pub fn adopt_contained_impl<C: ContainmentChild>(
    child: C,
) -> Result<ContainmentGuard<C>, ContainmentAdoptionError<C>> {
    let pid = match child.process_id() {
        Some(pid) => pid,
        None => {
            return Err(ContainmentAdoptionError {
                error: SysprimsError::invalid_argument("child process id is unavailable"),
                child,
            });
        }
    };
    let identity = match capture_containment_identity(pid) {
        Ok(identity) => identity,
        Err(error) => return Err(ContainmentAdoptionError { error, child }),
    };
    let process = match child.raw_process_handle() {
        Some(process) => process as HANDLE,
        None => {
            return Err(ContainmentAdoptionError {
                error: SysprimsError::invalid_argument("child process handle is unavailable"),
                child,
            });
        }
    };
    let job = match create_job_object() {
        Ok(job) => unsafe { OwnedHandle::from_raw_handle(job) },
        Err(error) => return Err(ContainmentAdoptionError { error, child }),
    };
    if unsafe { AssignProcessToJobObject(job.as_raw_handle() as HANDLE, process) } == 0 {
        return Err(ContainmentAdoptionError {
            error: last_group_error("AssignProcessToJobObject failed"),
            child,
        });
    }

    Ok(ContainmentGuard {
        child: Some(child),
        identity,
        reliability: TreeKillReliability::Unproven,
        boundary_strength: ContainmentBoundaryStrength::Unknown,
        finalized: false,
        job,
    })
}

pub fn contain_acquired_windows_job_impl<C: ContainmentChild>(
    child: C,
    receipt: WindowsJobReceipt,
) -> Result<ContainmentGuard<C>, ContainmentAdoptionError<C>> {
    let pid = match child.process_id() {
        Some(pid) if pid == receipt.process_id => pid,
        _ => {
            return Err(ContainmentAdoptionError {
                error: SysprimsError::invalid_argument(
                    "Windows Job receipt process id does not match the owned child",
                ),
                child,
            });
        }
    };
    let process = match child.raw_process_handle() {
        Some(process) if process as usize == receipt.process_handle => process as HANDLE,
        _ => {
            return Err(ContainmentAdoptionError {
                error: SysprimsError::invalid_argument(
                    "Windows Job receipt process handle does not match the owned child",
                ),
                child,
            });
        }
    };
    if unsafe { GetProcessId(process) } != pid {
        return Err(ContainmentAdoptionError {
            error: SysprimsError::invalid_argument(
                "owned Windows process handle no longer identifies the receipt child",
            ),
            child,
        });
    }
    let job = receipt.job;
    let mut member = 0;
    if unsafe { IsProcessInJob(process, job.as_raw_handle() as HANDLE, &mut member) } == 0 {
        return Err(ContainmentAdoptionError {
            error: last_group_error("IsProcessInJob receipt verification failed"),
            child,
        });
    }
    if member == 0 {
        return Err(ContainmentAdoptionError {
            error: SysprimsError::group_creation_failed(
                "owned child is no longer a member of the prepared Job",
            ),
            child,
        });
    }
    let identity = match capture_containment_identity(pid) {
        Ok(identity) => identity,
        Err(error) => return Err(ContainmentAdoptionError { error, child }),
    };

    Ok(ContainmentGuard {
        child: Some(child),
        identity,
        reliability: TreeKillReliability::Guaranteed,
        boundary_strength: ContainmentBoundaryStrength::KernelEnforcedJob,
        finalized: false,
        job,
    })
}

pub fn terminate_contained_impl<C: ContainmentChild>(
    guard: &mut ContainmentGuard<C>,
    config: TerminateTreeConfig,
) -> SysprimsResult<ContainmentOutcome> {
    let child = guard
        .child
        .as_mut()
        .expect("active containment guard retains its child");
    if child.process_id() != Some(guard.identity.pid) {
        return Err(SysprimsError::invalid_argument(
            "owned child identity changed; refusing containment operation",
        ));
    }
    let job = guard.job.as_raw_handle() as HANDLE;
    if child.raw_process_handle().is_none() {
        return Err(SysprimsError::invalid_argument(
            "owned process handle is unavailable; refusing containment operation",
        ));
    }
    if unsafe { TerminateJobObject(job, 1) } == 0 {
        return Err(SysprimsError::system(
            "TerminateJobObject failed",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        ));
    }
    let _ = wait_for_contained_child_exit(child, Duration::from_millis(config.kill_timeout_ms))?;
    let completion = observe_job_completion(job);
    let exited = reap_contained_child(child)?;

    let mut warnings = Vec::new();
    if guard.reliability == TreeKillReliability::Unproven {
        warnings.push(
            "Post-spawn Job Object adoption has an escape window and is unproven".to_string(),
        );
    }
    if !exited {
        warnings.push("Timed out waiting to reap contained child".to_string());
    } else {
        guard.finalized = true;
    }

    Ok(ContainmentOutcome {
        identity: guard.identity.clone(),
        pgid: None,
        signal_sent: None,
        kill_signal: None,
        escalated: false,
        exited,
        timed_out: !exited,
        tree_kill_reliability: guard.reliability,
        boundary_strength: guard.boundary_strength,
        completion,
        warnings,
    })
}

pub fn contained_child_has_exited<C: ContainmentChild>(
    guard: &ContainmentGuard<C>,
) -> SysprimsResult<bool> {
    let child = guard
        .child
        .as_ref()
        .expect("active containment guard retains its child");
    if child.process_id() != Some(guard.identity.pid) {
        return Err(SysprimsError::invalid_argument(
            "owned child identity changed; refusing containment operation",
        ));
    }
    let process = child.raw_process_handle().ok_or_else(|| {
        SysprimsError::invalid_argument(
            "owned process handle is unavailable; refusing containment operation",
        )
    })? as HANDLE;

    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(SysprimsError::system(
            "failed to observe contained child state",
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        )),
    }
}

pub fn drop_contained_impl<C: ContainmentChild>(guard: &mut ContainmentGuard<C>) {
    let child = guard
        .child
        .as_mut()
        .expect("active containment guard retains its child");
    if child.process_id() != Some(guard.identity.pid) || child.raw_process_handle().is_none() {
        return;
    }

    let _ = unsafe { TerminateJobObject(guard.job.as_raw_handle() as HANDLE, 1) };
    let _ = wait_for_contained_child(child, Duration::from_secs(2));
    guard.finalized = true;
}

fn wait_for_contained_child<C: ContainmentChild>(
    child: &mut C,
    timeout: Duration,
) -> SysprimsResult<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(true) => return Ok(true),
            Ok(false) if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            Ok(false) => return Ok(false),
            Err(error) => {
                return Err(SysprimsError::system(
                    format!("failed to reap contained child: {error}"),
                    error.raw_os_error().unwrap_or(0),
                ));
            }
        }
    }
}

fn wait_for_contained_child_exit<C: ContainmentChild>(
    child: &C,
    timeout: Duration,
) -> SysprimsResult<bool> {
    let process = child.raw_process_handle().ok_or_else(|| {
        SysprimsError::invalid_argument(
            "owned process handle is unavailable; refusing containment operation",
        )
    })? as HANDLE;
    let deadline = Instant::now() + timeout;
    loop {
        match unsafe { WaitForSingleObject(process, 0) } {
            WAIT_OBJECT_0 => return Ok(true),
            WAIT_TIMEOUT if Instant::now() < deadline => std::thread::sleep(POLL_INTERVAL),
            WAIT_TIMEOUT => return Ok(false),
            _ => {
                return Err(SysprimsError::system(
                    "failed to observe contained child state",
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                ));
            }
        }
    }
}

fn reap_contained_child<C: ContainmentChild>(child: &mut C) -> SysprimsResult<bool> {
    child.try_wait().map_err(|error| {
        SysprimsError::system(
            format!("failed to reap contained child: {error}"),
            error.raw_os_error().unwrap_or(0),
        )
    })
}

#[derive(Debug)]
struct JobProcessSnapshot {
    assigned: usize,
    pids: Vec<u32>,
}

#[derive(Debug, PartialEq, Eq)]
enum JobQueryError {
    RetryWithCapacity(usize),
    Unavailable,
}

const INITIAL_JOB_PROCESS_ID_CAPACITY: usize = 64;

fn query_job_process_snapshot(
    job: HANDLE,
    capacity: usize,
) -> Result<JobProcessSnapshot, JobQueryError> {
    if capacity == 0 || capacity >= MAX_COMPLETION_OBSERVED_PIDS {
        return Err(JobQueryError::Unavailable);
    }
    let pid_word_offset = std::mem::offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList)
        / std::mem::size_of::<usize>();
    let mut words = Vec::<usize>::new();
    words
        .try_reserve_exact(capacity + pid_word_offset)
        .map_err(|_| JobQueryError::Unavailable)?;
    words.resize(capacity + pid_word_offset, 0);
    let byte_len = words
        .len()
        .checked_mul(std::mem::size_of::<usize>())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or(JobQueryError::Unavailable)?;
    let success = unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicProcessIdList,
            words.as_mut_ptr().cast(),
            byte_len,
            ptr::null_mut(),
        )
    };
    let header = unsafe { &*words.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
    let assigned = header.NumberOfAssignedProcesses as usize;
    let listed = header.NumberOfProcessIdsInList as usize;
    if success == 0 {
        let error = std::io::Error::last_os_error().raw_os_error();
        return if error == Some(ERROR_MORE_DATA as i32) {
            Err(JobQueryError::RetryWithCapacity(assigned.max(listed)))
        } else {
            Err(JobQueryError::Unavailable)
        };
    }
    if listed > capacity || listed >= MAX_COMPLETION_OBSERVED_PIDS {
        return Err(JobQueryError::Unavailable);
    }
    let mut pids = Vec::new();
    pids.try_reserve_exact(listed)
        .map_err(|_| JobQueryError::Unavailable)?;
    for pid in &words[pid_word_offset..pid_word_offset + listed] {
        pids.push(u32::try_from(*pid).map_err(|_| JobQueryError::Unavailable)?);
    }
    Ok(JobProcessSnapshot { assigned, pids })
}

fn observe_job_completion(job: HANDLE) -> ContainmentCompletionEvidence {
    observe_job_completion_with(|capacity| query_job_process_snapshot(job, capacity))
}

fn observe_job_completion_with<F>(mut query: F) -> ContainmentCompletionEvidence
where
    F: FnMut(usize) -> Result<JobProcessSnapshot, JobQueryError>,
{
    let observation = ContainmentObservation::WindowsJobProcessIdList;
    let mut capacity = INITIAL_JOB_PROCESS_ID_CAPACITY;
    for _ in 0..=MAX_COMPLETION_OBSERVATION_RETRIES {
        let snapshot = match query(capacity) {
            Ok(snapshot) => snapshot,
            Err(JobQueryError::RetryWithCapacity(required)) => {
                let next = required.max(capacity.saturating_mul(2));
                if next >= MAX_COMPLETION_OBSERVED_PIDS {
                    return unknown_completion(observation);
                }
                capacity = next;
                continue;
            }
            Err(JobQueryError::Unavailable) => return unknown_completion(observation),
        };
        if snapshot.assigned == snapshot.pids.len()
            && snapshot.assigned < MAX_COMPLETION_OBSERVED_PIDS
        {
            return completion_from_pids(observation, snapshot.pids);
        }
        let next = snapshot.assigned.max(capacity);
        if next >= MAX_COMPLETION_OBSERVED_PIDS {
            return unknown_completion(observation);
        }
        capacity = next;
    }
    unknown_completion(observation)
}

pub fn run_with_timeout_impl(
    command: &str,
    args: &[&str],
    timeout: Duration,
    config: &TimeoutConfig,
) -> SysprimsResult<TimeoutOutcome> {
    let use_job_object = config.grouping == GroupingMode::GroupByDefault;
    let mut reliability = TreeKillReliability::Unproven;

    // Create Job Object if GroupByDefault
    let mut job_handle: Option<HANDLE> = if use_job_object {
        match create_job_object() {
            Ok(handle) => Some(handle),
            Err(_) => {
                // Fallback: proceed without Job Object
                reliability = TreeKillReliability::BestEffort;
                None
            }
        }
    } else {
        reliability = TreeKillReliability::BestEffort;
        None
    };

    // Spawn the child process
    let mut child = {
        let _inherit_guard = WINDOWS_SPAWN_INHERIT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Command::new(command).args(args).spawn()
    }
    .map_err(|e| {
        // Clean up job handle on error
        if let Some(job) = job_handle {
            unsafe { CloseHandle(job) };
        }
        if e.kind() == std::io::ErrorKind::NotFound {
            SysprimsError::not_found_command(command)
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            SysprimsError::permission_denied_command(command)
        } else {
            SysprimsError::spawn_failed(command, e.to_string())
        }
    })?;

    // Assign process to Job Object if available
    if let Some(job) = job_handle {
        let process_handle = child.as_raw_handle() as HANDLE;
        let assigned = unsafe { AssignProcessToJobObject(job, process_handle) };
        if assigned == 0 {
            // Failed to assign - fall back to best-effort
            reliability = TreeKillReliability::BestEffort;
            unsafe { CloseHandle(job) };
            job_handle = None;
        }
    }

    let start = Instant::now();

    // Wait loop with timeout
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Child exited within timeout
                if let Some(job) = job_handle {
                    unsafe { CloseHandle(job) };
                }
                return Ok(TimeoutOutcome::Completed {
                    exit_status: status,
                });
            }
            Ok(None) => {
                // Still running - check timeout
                if start.elapsed() >= timeout {
                    // Timeout! Kill the tree
                    return kill_tree(&mut child, job_handle, config, reliability);
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                if let Some(job) = job_handle {
                    unsafe { CloseHandle(job) };
                }
                return Err(SysprimsError::system(
                    format!("wait failed: {}", e),
                    e.raw_os_error().unwrap_or(0),
                ));
            }
        }
    }
}

/// Create a Job Object configured to kill all processes on close.
fn create_job_object() -> SysprimsResult<HANDLE> {
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() || job == INVALID_HANDLE_VALUE {
            return Err(SysprimsError::group_creation_failed(
                "CreateJobObjectW failed",
            ));
        }

        // Configure job to kill all processes when handle is closed
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let result = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );

        if result == 0 {
            CloseHandle(job);
            return Err(SysprimsError::group_creation_failed(
                "SetInformationJobObject failed",
            ));
        }

        Ok(job)
    }
}

pub fn spawn_in_group_impl(config: SpawnInGroupConfig) -> SysprimsResult<SpawnInGroupResult> {
    let _ = config;
    Err(SysprimsError::not_supported(
        "spawn_in_group without an owned containment guard",
        "windows; use spawn_contained",
    ))
}

/// Kill the process tree.
///
/// If Job Object is available, terminates the entire job.
/// Otherwise, kills only the direct child.
fn kill_tree(
    child: &mut Child,
    job_handle: Option<HANDLE>,
    config: &TimeoutConfig,
    reliability: TreeKillReliability,
) -> SysprimsResult<TimeoutOutcome> {
    if let Some(job) = job_handle {
        // Terminate all processes in the job
        // Exit code 1 is arbitrary; use sysprims-timeout CLI for nuanced codes
        unsafe {
            TerminateJobObject(job, 1);
            CloseHandle(job);
        }
    } else {
        // Fallback: terminate direct child only
        let _ = child.kill();
    }

    // Reap the child
    let _ = child.wait();

    Ok(TimeoutOutcome::TimedOut {
        signal_sent: config.signal,
        escalated: false, // Windows doesn't have signal escalation
        tree_kill_reliability: reliability,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use windows_sys::Win32::System::JobObjects::{
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
    };
    use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

    #[test]
    fn prepared_job_disables_breakaway_modes() {
        let prepared = PreparedWindowsJob::new().expect("prepared Job creation failed");
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let result = unsafe {
            QueryInformationJobObject(
                prepared.job.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        assert_ne!(result, 0, "prepared Job policy query failed");
        let flags = info.BasicLimitInformation.LimitFlags;
        assert_ne!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
        assert_eq!(flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0);
        assert_eq!(flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);
    }

    #[test]
    fn prepared_job_seals_exact_suspended_child() {
        let prepared = PreparedWindowsJob::new().expect("prepared Job creation failed");
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_SUSPENDED);
        let child = command.spawn().expect("suspended test child spawn failed");
        let process = child.as_raw_handle();
        let receipt = unsafe {
            prepared
                .assign_process(process)
                .expect("exact suspended child assignment failed")
        };
        let mut guard = unsafe {
            crate::contain_acquired_windows_job(child, receipt)
                .expect("receipt-bound Job containment failed")
        };

        assert_eq!(
            guard.tree_kill_reliability(),
            TreeKillReliability::Guaranteed
        );
        assert_eq!(
            guard.boundary_strength(),
            ContainmentBoundaryStrength::KernelEnforcedJob
        );
        assert!(
            !contained_child_has_exited(&guard).expect("suspended child observation failed"),
            "suspended child must not execute before an explicit resume"
        );

        let outcome = guard
            .terminate(TerminateTreeConfig::default())
            .expect("suspended child Job termination failed");
        assert!(outcome.exited);
        assert_eq!(
            outcome.boundary_strength,
            ContainmentBoundaryStrength::KernelEnforcedJob
        );
        assert!(matches!(
            outcome.completion,
            ContainmentCompletionEvidence::Empty { .. }
        ));
    }

    #[test]
    fn contained_job_terminates_owned_child() {
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = command.spawn().expect("test child spawn failed");
        let mut guard = match adopt_contained_impl(child) {
            Ok(guard) => guard,
            Err(mut adoption) => {
                let _ = adoption.child.kill();
                let _ = adoption.child.wait();
                panic!("contained adoption failed: {}", adoption.error);
            }
        };
        assert_eq!(guard.reliability, TreeKillReliability::Unproven);
        let outcome = terminate_contained_impl(&mut guard, TerminateTreeConfig::default())
            .expect("Job termination failed");
        assert!(outcome.exited);
        assert_eq!(outcome.signal_sent, None);
        assert!(matches!(
            outcome.completion,
            ContainmentCompletionEvidence::Empty { .. }
        ));
    }

    #[test]
    fn contained_job_completes_normally_before_releasing_child() {
        let child = Command::new("cmd")
            .args(["/C", "ping -n 2 127.0.0.1 >NUL"])
            .spawn()
            .expect("test child spawn failed");
        let mut guard = adopt_contained_impl(child).expect("contained adoption failed");
        let deadline = Instant::now() + Duration::from_secs(5);
        let outcome = loop {
            if let Some(outcome) = guard
                .try_complete(TerminateTreeConfig::default())
                .expect("contained completion failed")
            {
                break outcome;
            }
            assert!(Instant::now() < deadline, "contained child did not exit");
            std::thread::sleep(POLL_INTERVAL);
        };
        assert!(outcome.exited);
        assert!(matches!(
            outcome.completion,
            ContainmentCompletionEvidence::Empty { .. }
        ));
        let mut child = match guard.into_child() {
            Ok(child) => child,
            Err(_) => panic!("finalized guard should release its reaped child"),
        };
        assert!(child
            .try_wait()
            .expect("child status should remain available")
            .is_some());
    }

    #[test]
    fn active_guard_drop_terminates_owned_child() {
        let child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("test child spawn failed");
        let pid = child.id();
        let guard = adopt_contained_impl(child).expect("contained adoption failed");

        drop(guard);

        assert!(
            sysprims_proc::is_fully_gone(pid).expect("failed to inspect dropped child"),
            "active guard drop must terminate and reap its child"
        );
    }

    #[test]
    fn pid_only_spawn_fails_closed() {
        let error = spawn_in_group_impl(SpawnInGroupConfig {
            argv: vec!["cmd".to_string(), "/C".to_string(), "exit 0".to_string()],
            cwd: None,
            env: None,
        })
        .expect_err("PID-only Windows spawn must fail closed");
        assert!(matches!(error, SysprimsError::NotSupported { .. }));
    }

    #[test]
    fn owned_spawn_fails_before_starting_on_windows() {
        let command = Command::new("cmd");
        let error = match spawn_contained_impl(command) {
            Ok(_) => panic!("Windows owned spawn requires a suspended-launch seam"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ContainmentSpawnError::Spawn(SysprimsError::NotSupported { .. })
        ));
    }

    #[test]
    fn job_observation_retries_incomplete_snapshot() {
        let mut attempts = 0;
        let evidence = observe_job_completion_with(|_| {
            attempts += 1;
            if attempts == 1 {
                Ok(JobProcessSnapshot {
                    assigned: 2,
                    pids: vec![17],
                })
            } else {
                Ok(JobProcessSnapshot {
                    assigned: 2,
                    pids: vec![23, 17],
                })
            }
        });
        assert_eq!(attempts, 2);
        assert_eq!(
            evidence,
            ContainmentCompletionEvidence::Survivors {
                observation: ContainmentObservation::WindowsJobProcessIdList,
                observed_count: 2,
                survivor_pids: vec![17, 23],
            }
        );
    }

    #[test]
    fn job_observation_grows_incomplete_query_buffer() {
        let mut capacities = Vec::new();
        let evidence = observe_job_completion_with(|capacity| {
            capacities.push(capacity);
            if capacity < 200 {
                Err(JobQueryError::RetryWithCapacity(200))
            } else {
                Ok(JobProcessSnapshot {
                    assigned: 0,
                    pids: Vec::new(),
                })
            }
        });
        assert_eq!(capacities, vec![INITIAL_JOB_PROCESS_ID_CAPACITY, 200]);
        assert_eq!(
            evidence,
            ContainmentCompletionEvidence::Empty {
                observation: ContainmentObservation::WindowsJobProcessIdList,
            }
        );
    }

    #[test]
    fn job_observation_failure_is_unknown() {
        let mut attempts = 0;
        let evidence = observe_job_completion_with(|_| {
            attempts += 1;
            Err(JobQueryError::Unavailable)
        });
        assert_eq!(attempts, 1);
        assert_eq!(
            evidence,
            ContainmentCompletionEvidence::Unknown {
                observation: ContainmentObservation::WindowsJobProcessIdList,
            }
        );
    }

    #[test]
    fn job_observation_at_pid_limit_is_unknown() {
        let evidence = observe_job_completion_with(|_| {
            Err(JobQueryError::RetryWithCapacity(
                MAX_COMPLETION_OBSERVED_PIDS,
            ))
        });
        assert_eq!(
            evidence,
            ContainmentCompletionEvidence::Unknown {
                observation: ContainmentObservation::WindowsJobProcessIdList,
            }
        );
    }
}
