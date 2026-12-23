//! sysprims-proc: Process inspection and enumeration utilities
//!
//! This crate provides cross-platform process inspection capabilities with a stable
//! JSON schema for automation. It supports listing all processes, filtering by various
//! criteria, and getting details for a specific PID.
//!
//! ## Features
//!
//! - **Process enumeration**: List all running processes
//! - **Process inspection**: Get details for a single process by PID
//! - **Filtering**: Filter by name, state, CPU, memory, user
//! - **Stable JSON output**: Schema-versioned output for automation
//!
//! ## Platform Support
//!
//! | Feature | Linux | macOS | Windows |
//! |---------|-------|-------|---------|
//! | PID enumeration | /proc | proc_listpids | Toolhelp32 |
//! | Process info | /proc/[pid]/* | proc_pidinfo | OpenProcess |
//! | CPU usage | /proc/[pid]/stat | proc_pidinfo | GetProcessTimes |
//! | Memory usage | /proc/[pid]/statm | proc_pidinfo | GetProcessMemoryInfo |
//!
//! ## Examples
//!
//! ```rust,no_run
//! use sysprims_proc::{snapshot, get_process, ProcessFilter};
//!
//! // Get all processes
//! let snap = snapshot().unwrap();
//! println!("Found {} processes", snap.processes.len());
//!
//! // Get current process
//! let self_info = get_process(std::process::id()).unwrap();
//! println!("Current process: {} (PID {})", self_info.name, self_info.pid);
//!
//! // Filter processes by name
//! let filter = ProcessFilter {
//!     name_contains: Some("rust".into()),
//!     ..Default::default()
//! };
//! let filtered = sysprims_proc::snapshot_filtered(&filter).unwrap();
//! ```

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use sysprims_core::schema::{
    ANCESTORS_RESULT_V1, DESCENDANTS_RESULT_SAMPLED_V1, DESCENDANTS_RESULT_V1, FD_SNAPSHOT_V1,
    GUARD_EVENT_V1, PORT_BINDINGS_V1, PORT_FILTER_V1, PROCESS_INFO_SAMPLED_V1, PROCESS_INFO_V1,
    WAIT_PID_RESULT_V1,
};
use sysprims_core::time::now_rfc3339;
use sysprims_core::{get_platform, time, SysprimsError, SysprimsResult};
use sysprims_signal::guard;

// Platform-specific implementations
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Read-only `native-process-observation:v0` OS collectors and continuity handles.
pub mod observation;

/// Cross-platform host load, physical memory, pressure, and Linux cgroup v2 snapshot (`host-load-snapshot/v1`).
pub mod host_load;
pub use host_load::{
    host_load, parse_host_load_snapshot_json, HostCgroupCpuMax, HostCgroupLimit, HostCgroupScope,
    HostCgroupV2, HostLoadAvg, HostLoadCpu, HostLoadMemory, HostLoadPressure, HostLoadSnapshot,
    HostLoadWarning, HostLoadWarningField, HostLoadWarningReason, HostMemoryAvailableBasis,
    HostPsi, HostPsiCpuResource, HostPsiResource, HostPsiStall,
};

/// Re-exported process-bound signal and exit-watch handle (`ProcessHandle`) from `sysprims-signal`.
pub use sysprims_signal::{
    open_process_handle, open_process_handle_verified, ProcessHandle, SignalBinding,
};

// Re-export the platform implementation
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

// ============================================================================
// Core Types
// ============================================================================

/// Snapshot of all processes at a point in time.
///
/// Contains a list of process information with a timestamp and schema identifier.
#[derive(Debug, Clone, Serialize)]
pub struct ProcessSnapshot {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// Timestamp of snapshot (ISO 8601).
    pub timestamp: String,

    /// List of processes.
    pub processes: Vec<ProcessInfo>,
}

/// Result of waiting for a PID to exit.
///
/// Best-effort cross-platform semantics:
/// - On Unix, this uses a polling strategy (we are not necessarily the parent).
/// - On Windows, this uses process wait APIs when available.
#[derive(Debug, Clone, Serialize)]
pub struct WaitPidResult {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// Timestamp of result creation (ISO 8601).
    pub timestamp: String,

    /// Current platform (e.g., "linux", "macos", "windows").
    pub platform: &'static str,

    /// PID waited on.
    pub pid: u32,

    /// True if the process was observed to have exited.
    pub exited: bool,

    /// True if the wait timed out before exit was observed.
    pub timed_out: bool,

    /// Exit code when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,

    /// Warnings about degraded visibility.
    pub warnings: Vec<String>,
}

/// Snapshot of listening ports at a point in time.
#[derive(Debug, Clone, Serialize)]
pub struct PortBindingsSnapshot {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// Timestamp of snapshot (ISO 8601).
    pub timestamp: String,

    /// Current platform (e.g., "linux", "macos", "windows").
    pub platform: &'static str,

    /// List of socket bindings.
    pub bindings: Vec<PortBinding>,

    /// Warnings about partial visibility or skipped entries.
    pub warnings: Vec<String>,
}

/// Listening socket binding information.
#[derive(Debug, Clone, Serialize)]
pub struct PortBinding {
    /// Protocol for the socket.
    pub protocol: Protocol,

    /// Local address (None if unknown).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<IpAddr>,

    /// Local port for the socket.
    pub local_port: u16,

    /// Socket state (e.g., "listen" for TCP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,

    /// Owning process ID (None if attribution not available).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,

    /// Owning process info (best-effort).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,

    /// Socket inode when available (Linux-only).
    #[serde(skip)]
    pub inode: Option<u64>,
}

/// Protocol for a socket binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

/// Filter for port queries.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortFilter {
    /// Filter by protocol (tcp/udp).
    pub protocol: Option<Protocol>,

    /// Filter by local port.
    pub local_port: Option<u16>,
}

/// File descriptor kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FdKind {
    File,
    Socket,
    Pipe,
    Unknown,
}

/// Filter for fd queries.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FdFilter {
    /// Filter by fd kind.
    pub kind: Option<FdKind>,
}

impl FdFilter {
    pub fn validate(&self) -> SysprimsResult<()> {
        // No numeric ranges for now.
        Ok(())
    }
}

/// Information about a single file descriptor.
#[derive(Debug, Clone, Serialize)]
pub struct FdInfo {
    /// File descriptor number.
    pub fd: u32,

    /// Best-effort fd classification.
    pub kind: FdKind,

    /// Best-effort resolved path/target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Snapshot of open file descriptors for a process.
#[derive(Debug, Clone, Serialize)]
pub struct FdSnapshot {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// Timestamp of snapshot (ISO 8601).
    pub timestamp: String,

    /// Current platform (e.g., "linux", "macos", "windows").
    pub platform: &'static str,

    /// Target PID.
    pub pid: u32,

    /// List of open file descriptors.
    pub fds: Vec<FdInfo>,

    /// Warnings about partial visibility.
    pub warnings: Vec<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Controlling terminal attachment state for a process.
///
/// Display names alone are not stable cross-namespace join keys; callers
/// joining across namespaces should pair `(device, raw_dev)` with process
/// namespace identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ControllingTty {
    /// Process is positively observed to be attached to a controlling terminal.
    ///
    /// `device` is the normalized short device name (e.g., `"ttys014"`,
    /// `"pts/3"`, `"tty1"`) when resolvable, or `None` if the device number
    /// could not be mapped to a name. `raw_dev` is the underlying OS device
    /// number so an unresolvable name still reads as attached and distinct
    /// device pairs never silently collapse.
    Attached {
        #[serde(skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        raw_dev: u64,
    },
    /// Process is positively observed to have no controlling terminal.
    Detached,
    /// Controlling terminal cannot be observed on this platform or is unavailable.
    Unsupported,
}

/// Host memory pressure level reported by the OS kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HostMemoryPressureLevel {
    /// Normal memory pressure.
    Normal,
    /// Warning / elevated memory pressure.
    Warn,
    /// Critical memory pressure.
    Critical,
}

/// Options controlling optional process detail collection.
///
/// Existing APIs default to all flags `false` to preserve backwards
/// compatibility with both `Default::default()` and older JSON readers.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ProcessOptions {
    /// Include environment variables in `ProcessInfo.env`.
    ///
    /// Platform notes:
    /// - Linux/macOS: best-effort for visible processes.
    /// - Windows: currently unsupported (`env` remains `None`).
    pub include_env: bool,

    /// Include thread count in `ProcessInfo.thread_count`.
    pub include_threads: bool,

    /// Omit command-line arguments and skip argv kernel reads
    /// (`KERN_PROCARGS2` on macOS, `/proc/[pid]/cmdline` on Linux).
    ///
    /// When enabled, `ProcessInfo.cmdline` is empty and `ProcessInfo.name`
    /// falls back to the kernel short name (`comm`, ~15–16 chars) or
    /// executable basename, which may differ from default mode.
    ///
    /// Cannot be combined with `include_env: true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub omit_cmdline: bool,

    /// Include controlling terminal state in `ProcessInfo.controlling_tty`.
    ///
    /// Defaults to `false` so default JSON snapshots remain strictly compatible
    /// with `process-info.schema.json` consumers.
    #[serde(default, skip_serializing_if = "is_false")]
    pub include_controlling_tty: bool,
}

impl ProcessOptions {
    /// Enable environment variable collection.
    pub fn with_env(mut self) -> Self {
        self.include_env = true;
        self
    }

    /// Enable thread count collection.
    pub fn with_threads(mut self) -> Self {
        self.include_threads = true;
        self
    }

    /// Omit command-line arguments and skip argv kernel reads.
    ///
    /// Cannot be combined with [`Self::with_env`].
    pub fn without_cmdline(mut self) -> Self {
        self.omit_cmdline = true;
        self
    }

    /// Enable controlling terminal collection on `ProcessInfo.controlling_tty`.
    pub fn with_controlling_tty(mut self) -> Self {
        self.include_controlling_tty = true;
        self
    }
}

/// Safety caps for environment collection when proc_ext is enabled.
#[cfg(all(feature = "proc_ext", unix))]
pub(crate) const MAX_ENV_ENTRIES: usize = 1024;
#[cfg(all(feature = "proc_ext", unix))]
pub(crate) const MAX_ENV_KEY_BYTES: usize = 1024;
#[cfg(all(feature = "proc_ext", unix))]
pub(crate) const MAX_ENV_VALUE_BYTES: usize = 4096;
#[cfg(all(feature = "proc_ext", unix))]
pub(crate) const MAX_ENV_TOTAL_BYTES: usize = 1_048_576;

/// Information about a single process.
///
/// All fields are populated on a best-effort basis. Fields that cannot be read
/// (e.g., due to permissions) are set to default values or `None`.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct ProcessInfo {
    /// Process ID.
    pub pid: u32,

    /// Parent process ID.
    pub ppid: u32,

    /// Process name (executable name, max 255 chars).
    pub name: String,

    /// Owner username (None if unavailable due to permissions).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,

    /// CPU usage normalized 0-100 across all cores.
    ///
    /// Note: This is an instantaneous value and may be 0 for short-lived
    /// processes or processes that were just started.
    pub cpu_percent: f64,

    /// Memory usage in kilobytes.
    pub memory_kb: u64,

    /// Seconds since process start.
    pub elapsed_seconds: u64,

    /// Process start time (Unix epoch milliseconds), when available.
    ///
    /// Best-effort: omitted if the platform cannot provide it or access is denied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time_unix_ms: Option<u64>,

    /// Executable path (absolute), when available.
    ///
    /// Best-effort: omitted if the platform cannot provide it or access is denied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,

    /// Process state.
    pub state: ProcessState,

    /// Command line arguments.
    ///
    /// May be empty if command line cannot be read (permissions, zombie process).
    pub cmdline: Vec<String>,

    /// Process environment variables (best-effort, opt-in via `ProcessOptions`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<BTreeMap<String, String>>,

    /// Thread count (best-effort, opt-in via `ProcessOptions`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_count: Option<u32>,

    /// Controlling terminal attachment state (best-effort, opt-in via
    /// [`ProcessOptions::with_controlling_tty`]).
    ///
    /// `None` means absent in older serialized data or unrequested; live
    /// snapshots with [`ProcessOptions::with_controlling_tty`] populate
    /// `Some(ControllingTty::...)` on all platforms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controlling_tty: Option<ControllingTty>,
}

impl Default for ProcessInfo {
    fn default() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            name: String::new(),
            user: None,
            cpu_percent: 0.0,
            memory_kb: 0,
            elapsed_seconds: 0,
            start_time_unix_ms: None,
            exe_path: None,
            state: ProcessState::Unknown,
            cmdline: Vec::new(),
            env: None,
            thread_count: None,
            controlling_tty: None,
        }
    }
}

/// Process state.
///
/// Maps platform-specific states to a common enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessState {
    /// Process is running or runnable.
    Running,
    /// Process is sleeping (interruptible or uninterruptible).
    Sleeping,
    /// Process is stopped (e.g., by a signal).
    Stopped,
    /// Process is a zombie (terminated but not reaped).
    Zombie,
    /// Process state could not be determined.
    Unknown,
}

/// Liveness classification of a PID.
///
/// Internal to the crate; the public surface is the [`is_live`] / [`is_fully_gone`]
/// predicates. Kept as a three-state enum so a zombie is distinguishable from a
/// fully-reaped process on platforms where that distinction is observable.
///
/// `Zombie` has no analogue on Windows (a PID is either live or gone), so the
/// Windows probe never constructs it; `allow(dead_code)` there keeps the shared
/// enum intact without tripping `-D warnings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
pub(crate) enum Liveness {
    /// The process exists and is in a live (non-zombie) state.
    Live,
    /// The process has exited but has not yet been reaped (Unix zombie).
    Zombie,
    /// No process record exists for the PID (never existed, or fully reaped).
    Gone,
}

/// Filter for process queries.
///
/// All fields are optional. Processes must match ALL specified criteria (AND logic).
/// Unknown fields in JSON input will result in `InvalidArgument` error.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessFilter {
    /// Filter by process name substring (case-insensitive).
    pub name_contains: Option<String>,

    /// Filter by exact process name (case-sensitive).
    pub name_equals: Option<String>,

    /// Filter by owner username (exact match).
    pub user_equals: Option<String>,

    /// Filter to specific PIDs.
    pub pid_in: Option<Vec<u32>>,

    /// Filter by parent PID.
    pub ppid: Option<u32>,

    /// Filter by process state.
    pub state_in: Option<Vec<ProcessState>>,

    /// Filter by minimum CPU usage (0-100).
    pub cpu_above: Option<f64>,

    /// Filter by minimum memory usage in KB.
    pub memory_above_kb: Option<u64>,

    /// Filter by minimum process age in seconds.
    ///
    /// Uses `elapsed_seconds` (best-effort, already cross-platform).
    pub running_for_at_least_secs: Option<u64>,
}

impl ProcessFilter {
    /// Validate filter values.
    ///
    /// Returns an error if any values are out of range.
    pub fn validate(&self) -> SysprimsResult<()> {
        if let Some(cpu) = self.cpu_above {
            if !(0.0..=100.0).contains(&cpu) {
                return Err(SysprimsError::invalid_argument(
                    "cpu_above must be between 0 and 100",
                ));
            }
        }
        Ok(())
    }
}

fn validate_process_options(options: &ProcessOptions) -> SysprimsResult<()> {
    if options.include_env && options.omit_cmdline {
        return Err(SysprimsError::invalid_argument(
            "include_env cannot be combined with omit_cmdline",
        ));
    }

    #[cfg(not(feature = "proc_ext"))]
    {
        if options.include_env || options.include_threads {
            return Err(SysprimsError::invalid_argument(
                "include_env/include_threads require the proc_ext feature",
            ));
        }
    }

    Ok(())
}

impl PortFilter {
    /// Validate filter values.
    pub fn validate(&self) -> SysprimsResult<()> {
        if let Some(port) = self.local_port {
            if port == 0 {
                return Err(SysprimsError::invalid_argument(
                    "local_port must be between 1 and 65535",
                ));
            }
        }
        Ok(())
    }

    pub fn schema_id() -> &'static str {
        PORT_FILTER_V1
    }
}

impl FdInfo {
    fn matches(&self, filter: &FdFilter) -> bool {
        if let Some(kind) = filter.kind {
            if self.kind != kind {
                return false;
            }
        }

        true
    }
}

impl PortBinding {
    fn matches(&self, filter: &PortFilter) -> bool {
        if let Some(protocol) = filter.protocol {
            if self.protocol != protocol {
                return false;
            }
        }

        if let Some(port) = filter.local_port {
            if self.local_port != port {
                return false;
            }
        }

        true
    }
}

impl ProcessFilter {
    /// Check if a process matches this filter.
    fn matches(&self, proc: &ProcessInfo) -> bool {
        // Name contains (case-insensitive)
        if let Some(ref pattern) = self.name_contains {
            if !proc.name.to_lowercase().contains(&pattern.to_lowercase()) {
                return false;
            }
        }

        // Name equals (exact)
        if let Some(ref name) = self.name_equals {
            if proc.name != *name {
                return false;
            }
        }

        // User equals
        if let Some(ref user) = self.user_equals {
            match &proc.user {
                Some(proc_user) if proc_user == user => {}
                _ => return false,
            }
        }

        // PID in list
        if let Some(ref pids) = self.pid_in {
            if !pids.contains(&proc.pid) {
                return false;
            }
        }

        // Parent PID
        if let Some(ppid) = self.ppid {
            if proc.ppid != ppid {
                return false;
            }
        }

        // State in list
        if let Some(ref states) = self.state_in {
            if !states.contains(&proc.state) {
                return false;
            }
        }

        // CPU above threshold
        if let Some(threshold) = self.cpu_above {
            if proc.cpu_percent < threshold {
                return false;
            }
        }

        // Memory above threshold
        if let Some(threshold) = self.memory_above_kb {
            if proc.memory_kb < threshold {
                return false;
            }
        }

        // Process age (minimum elapsed seconds)
        if let Some(min_secs) = self.running_for_at_least_secs {
            if proc.elapsed_seconds < min_secs {
                return false;
            }
        }

        true
    }
}

// ============================================================================
// Public API
// ============================================================================

/// Get a snapshot of all processes.
///
/// Returns a list of all processes visible to the current user. Processes that
/// cannot be read (e.g., due to permissions) are silently skipped.
///
/// # Examples
///
/// ```rust,no_run
/// // Replaces: ps -eo pid,comm
/// let snap = sysprims_proc::snapshot().unwrap();
/// for proc in &snap.processes {
///     println!("{}: {}", proc.pid, proc.name);
/// }
/// ```
pub fn snapshot() -> SysprimsResult<ProcessSnapshot> {
    snapshot_with_options(ProcessOptions::default())
}

/// Get a snapshot of all processes with optional extended fields.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::ProcessOptions;
///
/// // Replaces: ps -M -p <pid> plus line counting
/// let snap = sysprims_proc::snapshot_with_options(ProcessOptions::default().with_threads()).unwrap();
/// println!("{} processes", snap.processes.len());
/// ```
pub fn snapshot_with_options(options: ProcessOptions) -> SysprimsResult<ProcessSnapshot> {
    validate_process_options(&options)?;
    platform::snapshot_impl(&options)
}

/// Get total CPU time consumed by a process (kernel + user) in nanoseconds.
///
/// This is a best-effort value used for sampling-based CPU calculations.
///
/// Notes:
/// - The existing `ProcessInfo.cpu_percent` is a lifetime-average estimate.
/// - For near-instant CPU usage, callers should sample this value twice and
///   compute a rate over an interval.
///
/// # Examples
///
/// ```rust,no_run
/// let pid = std::process::id();
/// // Replaces: parsing top/ps CPU time columns
/// let total_ns = sysprims_proc::cpu_total_time_ns(pid).unwrap();
/// println!("cpu total ns: {}", total_ns);
/// ```
pub fn cpu_total_time_ns(pid: u32) -> SysprimsResult<u64> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    platform::cpu_total_time_ns_impl(pid)
}

/// Get a process's memory footprint in bytes using each platform's native
/// non-RSS footprint metric.
///
/// Unlike [`ProcessInfo::memory_kb`] (which reports resident set size, RSS),
/// this function queries each platform's footprint/private-memory accounting
/// metric without silently substituting RSS:
///
/// - **macOS:** `proc_pid_rusage(pid, RUSAGE_INFO_V2)` → `ri_phys_footprint`
///   (physical memory footprint in bytes, matching Activity Monitor's Memory
///   column and including compressed memory).
/// - **Linux:** `RssAnon + VmSwap` from `/proc/[pid]/status` (private anonymous
///   resident plus swapped-out memory in bytes, excluding clean shared
///   file-backed pages). Returns [`SysprimsError::NotSupported`] if `RssAnon`
///   is absent (for example on kernel threads) or accounting lines are malformed.
/// - **Windows:** `GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS_EX.PrivateUsage`,
///   private committed memory in bytes, which includes committed private pages
///   whether currently resident or paged out).
///
/// Note that these platform metrics are not identical across operating systems
/// (for example, Linux includes swapped-out anonymous memory and Windows reports
/// private committed bytes rather than strictly resident physical RAM).
///
/// # Examples
///
/// ```rust,no_run
/// let pid = std::process::id();
/// let bytes = sysprims_proc::memory_footprint_bytes(pid).unwrap();
/// println!("memory footprint: {} bytes", bytes);
/// ```
pub fn memory_footprint_bytes(pid: u32) -> SysprimsResult<u64> {
    validate_safe_pid(pid)?;
    platform::memory_footprint_bytes_impl(pid)
}

fn validate_safe_pid(pid: u32) -> SysprimsResult<()> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    Ok(())
}

/// Get the controlling terminal state for a single process by PID.
///
/// Returns `Err(SysprimsError::NotFound)` if the process does not exist, and
/// `Err(SysprimsError::PermissionDenied)` if access is denied (permission
/// denied is never mapped to a [`ControllingTty`] state).
pub fn controlling_tty(pid: u32) -> SysprimsResult<ControllingTty> {
    validate_safe_pid(pid)?;
    platform::controlling_tty_impl(pid)
}

/// Get the current working directory of a process by PID.
///
/// Best-effort point-in-time observation: concurrent `chdir` or directory
/// unlinking in the target process may race this query. Verifying live CWD
/// status stats the target directory entry, so daemon callers should keep this
/// on targeted PIDs rather than whole-table sweeps over stalled network/FUSE
/// mounts.
///
/// # Platform Notes
///
/// - **macOS:** Uses `proc_pidinfo(PROC_PIDVNODEPATHINFO)`.
/// - **Linux:** Inspects `/proc/<pid>/cwd` and checks target inode link count
///   (`st_nlink == 0`) to detect unlinked working directories without relying
///   on `" (deleted)"` suffix parsing.
/// - **Windows:** Supported for the current process (`pid == std::process::id()`);
///   not implemented for other processes in this version (returns `NotSupported`).
///
/// # Errors
///
/// - [`SysprimsError::InvalidArgument`] for PID `0` or `> i32::MAX`.
/// - [`SysprimsError::NotFound`] if the process does not exist.
/// - [`SysprimsError::PermissionDenied`] if access to the process is denied.
/// - [`SysprimsError::ResourceUnavailable`] if the process is live but its
///   working directory has been unlinked.
/// - [`SysprimsError::NotSupported`] for external PIDs on Windows.
pub fn process_cwd(pid: u32) -> SysprimsResult<PathBuf> {
    validate_safe_pid(pid)?;
    platform::process_cwd_impl(pid)
}

/// Get the current host memory pressure level reported by the OS kernel.
///
/// # Platform Notes
///
/// - **macOS:** Reads `sysctlbyname("kern.memorystatus_vm_pressure_level")`.
/// - **Linux / Windows:** Returns [`SysprimsError::NotSupported`] in `v0.7.0`.
pub fn host_memory_pressure() -> SysprimsResult<HostMemoryPressureLevel> {
    platform::host_memory_pressure_impl()
}

/// List direct child PIDs of a parent process (`ppid`).
///
/// Returns direct children only (no grandchildren), sorted and deduplicated,
/// best-effort under process churn. Distinguishes a missing/inaccessible parent
/// (`NotFound` / `PermissionDenied`) from a live parent with zero children
/// (`Ok(vec![])`).
pub fn child_pids(ppid: u32) -> SysprimsResult<Vec<u32>> {
    validate_safe_pid(ppid)?;
    let mut children = platform::child_pids_impl(ppid)?;
    children.sort_unstable();
    children.dedup();
    Ok(children)
}

/// Get a snapshot of listening ports.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::{listening_ports, PortFilter, Protocol};
///
/// // Replaces: lsof -nP -iTCP -sTCP:LISTEN
/// let filter = PortFilter {
///     protocol: Some(Protocol::Tcp),
///     local_port: Some(8080),
/// };
/// let snap = listening_ports(Some(&filter)).unwrap();
/// println!("bindings: {}", snap.bindings.len());
/// ```
pub fn listening_ports(filter: Option<&PortFilter>) -> SysprimsResult<PortBindingsSnapshot> {
    let filter = filter.cloned().unwrap_or_default();
    filter.validate()?;

    let mut snapshot = platform::listening_ports_impl()?;
    if filter.protocol.is_some() || filter.local_port.is_some() {
        snapshot.bindings.retain(|binding| binding.matches(&filter));
    }

    if snapshot.bindings.is_empty() && snapshot.warnings.is_empty() {
        let platform = get_platform();
        return Err(SysprimsError::not_supported("port bindings", platform));
    }

    Ok(snapshot)
}

/// List open file descriptors for a PID.
///
/// Best-effort cross-platform behavior:
/// - Linux: enumerates `/proc/<pid>/fd` symlinks.
/// - macOS: enumerates via libproc (`proc_pidinfo(PROC_PIDLISTFDS)`) and attempts path recovery.
/// - Windows: returns NotSupported.
///
/// # Examples
///
/// ```rust,no_run
/// let pid = std::process::id();
/// // Replaces: lsof -p <pid>
/// let snap = sysprims_proc::list_fds(pid, None).unwrap();
/// println!("fd count: {}", snap.fds.len());
/// ```
pub fn list_fds(pid: u32, filter: Option<&FdFilter>) -> SysprimsResult<FdSnapshot> {
    // Safety: avoid negative pid_t casting semantics on Unix.
    const MAX_SAFE_PID: u32 = i32::MAX as u32;
    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }

    let filter = filter.cloned().unwrap_or_default();
    filter.validate()?;

    let (mut fds, mut warnings) = platform::list_fds_impl(pid)?;
    if filter.kind.is_some() {
        fds.retain(|fd| fd.matches(&filter));
    }

    // Best-effort: provide a helpful warning if nothing visible.
    if fds.is_empty() {
        warnings.push("No file descriptors visible".to_string());
    }

    Ok(make_fd_snapshot(pid, fds, warnings))
}

/// Resolve a process by port and protocol.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::Protocol;
///
/// // Replaces: lsof -nP -iTCP:8080 -sTCP:LISTEN
/// let proc = sysprims_proc::process_by_port(8080, Protocol::Tcp).unwrap();
/// println!("{} {}", proc.pid, proc.name);
/// ```
pub fn process_by_port(port: u16, protocol: Protocol) -> SysprimsResult<ProcessInfo> {
    if port == 0 {
        return Err(SysprimsError::invalid_argument(
            "port must be between 1 and 65535",
        ));
    }

    let filter = PortFilter {
        protocol: Some(protocol),
        local_port: Some(port),
    };
    let snapshot = listening_ports(Some(&filter))?;
    let binding = snapshot
        .bindings
        .into_iter()
        .find(|binding| binding.pid.is_some())
        .ok_or_else(|| SysprimsError::not_found(port as u32))?;

    match binding.process {
        Some(process) => Ok(process),
        None => binding
            .pid
            .map(get_process)
            .unwrap_or_else(|| Err(SysprimsError::not_found(port as u32))),
    }
}

#[cfg(unix)]
fn aggregate_permission_warning(skipped: usize, label: &str) -> Option<String> {
    if skipped == 0 {
        None
    } else {
        Some(format!(
            "Skipped {} {} due to permission errors",
            skipped, label
        ))
    }
}

fn aggregate_error_warning(skipped: usize, label: &str) -> Option<String> {
    if skipped == 0 {
        None
    } else {
        Some(format!("Skipped {} {} due to read errors", skipped, label))
    }
}

/// Get a snapshot with filter applied.
///
/// Filters are applied after enumeration. All filter criteria must match (AND logic).
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::ProcessFilter;
///
/// // Replaces: ps output grep/awk pipelines
/// let filter = ProcessFilter {
///     name_contains: Some("nginx".into()),
///     cpu_above: Some(1.0),
///     ..Default::default()
/// };
/// let snap = sysprims_proc::snapshot_filtered(&filter).unwrap();
/// ```
pub fn snapshot_filtered(filter: &ProcessFilter) -> SysprimsResult<ProcessSnapshot> {
    snapshot_filtered_with_options(filter, ProcessOptions::default())
}

/// Get a snapshot with filter applied and optional extended fields.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::{ProcessFilter, ProcessOptions};
///
/// // Replaces: ps filters that require brittle grep/awk chains
/// let filter = ProcessFilter {
///     name_contains: Some("worker".into()),
///     ..Default::default()
/// };
/// let snap = sysprims_proc::snapshot_filtered_with_options(
///     &filter,
///     ProcessOptions::default().with_threads(),
/// )
/// .unwrap();
/// println!("{}", snap.processes.len());
/// ```
pub fn snapshot_filtered_with_options(
    filter: &ProcessFilter,
    options: ProcessOptions,
) -> SysprimsResult<ProcessSnapshot> {
    filter.validate()?;
    validate_process_options(&options)?;

    let mut snap = snapshot_with_options(options)?;
    snap.processes.retain(|p| filter.matches(p));
    Ok(snap)
}

/// Get information for a single process.
///
/// # Errors
///
/// Returns `NotFound` if the process does not exist.
/// Returns `PermissionDenied` if the process cannot be read.
///
/// # Liveness and zombies (cross-platform note)
///
/// This function reports a process's *record*, not a normalized liveness answer,
/// and the two platforms diverge for an exited-but-unreaped child. On Linux the
/// kernel keeps the PID in the process table with state
/// [`ProcessState::Zombie`] until the parent reaps it, so `get_process` returns
/// `Ok(_)` with `state == Zombie`. On macOS the same PID typically becomes
/// unreadable almost immediately, so `get_process` returns `Err(NotFound)`.
///
/// Treating `Ok(_)` as "alive" is therefore not portable. When you need "is this
/// process actually still running?" use [`is_live`] (returns `false` for zombies
/// on every platform); for "is every trace of it gone?" use [`is_fully_gone`]; to
/// block until exit, use [`wait_pid`]. If you keep using `get_process`, inspect
/// [`ProcessInfo::state`] and treat [`ProcessState::Zombie`] as not-running.
///
/// # Examples
///
/// ```rust,no_run
/// // Replaces: ps -p <pid> -o ... plus parsing
/// let self_info = sysprims_proc::get_process(std::process::id()).unwrap();
/// println!("Current process: {}", self_info.name);
/// ```
pub fn get_process(pid: u32) -> SysprimsResult<ProcessInfo> {
    get_process_with_options(pid, ProcessOptions::default())
}

/// Get information for a single process with optional extended fields.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::ProcessOptions;
///
/// // Replaces: ps eww -p <pid> when you need env/threads
/// let pid = std::process::id();
/// let proc = sysprims_proc::get_process_with_options(pid, ProcessOptions::default().with_threads()).unwrap();
/// println!("threads: {:?}", proc.thread_count);
/// ```
pub fn get_process_with_options(pid: u32, options: ProcessOptions) -> SysprimsResult<ProcessInfo> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    validate_process_options(&options)?;
    platform::get_process_impl(pid, &options)
}

// ============================================================================
// Descendants API
// ============================================================================

/// A single level in a descendants result.
#[derive(Debug, Clone, Serialize)]
pub struct DescendantsLevel {
    /// Depth level (1 = direct children, 2 = grandchildren, etc.).
    pub level: u32,

    /// Processes at this level.
    pub processes: Vec<ProcessInfo>,
}

/// Result of a descendants traversal.
#[derive(Debug, Clone, Serialize)]
pub struct DescendantsResult {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// Root PID that was traversed from.
    pub root_pid: u32,

    /// Maximum depth that was requested.
    pub max_levels: u32,

    /// Processes grouped by depth level.
    pub levels: Vec<DescendantsLevel>,

    /// Total number of descendant processes found (before filtering).
    pub total_found: usize,

    /// Number of processes matching the filter (after filtering).
    pub matched_by_filter: usize,

    /// Timestamp (ISO 8601).
    pub timestamp: String,

    /// Platform identifier.
    pub platform: &'static str,
}

/// CPU measurement mode for descendants traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CpuMode {
    /// Lifetime-average CPU usage (best-effort), normalized to 0-100.
    #[default]
    Lifetime,

    /// Sampled CPU usage over an interval (Activity Monitor / top style).
    ///
    /// Sampled values may exceed 100 when a process uses multiple cores.
    Monitor,
}

/// Configuration for descendants traversal.
#[derive(Debug, Clone)]
pub struct DescendantsConfig {
    /// PID to start traversal from.
    pub root_pid: u32,

    /// Maximum depth (1 = children only). `None` means traverse all levels.
    pub max_levels: Option<u32>,

    /// Optional process filter applied after traversal.
    pub filter: Option<ProcessFilter>,

    /// CPU measurement mode used before applying `cpu_above` filters.
    pub cpu_mode: CpuMode,

    /// Optional sample interval used when `cpu_mode = Monitor`.
    ///
    /// Defaults to 1 second when omitted.
    pub sample_duration: Option<Duration>,
}

/// Get descendants of a process using BFS traversal.
///
/// Performs a single snapshot and builds a parent→children map, then traverses
/// from `root_pid` up to `max_levels` deep. An optional filter is applied to
/// the results after traversal.
///
/// # Arguments
///
/// * `root_pid` - PID to start traversal from (must exist).
/// * `max_levels` - Maximum depth (1 = children only, u32::MAX = all).
/// * `filter` - Optional filter applied to descendant processes.
///
/// # Safety
///
/// Validates `root_pid` against ADR-0011 forbidden values (0, > i32::MAX).
///
/// # Examples
///
/// ```rust,no_run
/// // Replaces: pstree/ps --ppid traversal and text parsing
/// let root = std::process::id();
/// let result = sysprims_proc::descendants(root, 1, None).unwrap();
/// println!("matched: {}", result.matched_by_filter);
/// ```
pub fn descendants(
    root_pid: u32,
    max_levels: u32,
    filter: Option<&ProcessFilter>,
) -> SysprimsResult<DescendantsResult> {
    descendants_with_options(root_pid, max_levels, filter, ProcessOptions::default())
}

/// Get descendants of a process using BFS traversal with optional extended fields.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::{ProcessOptions, ProcessFilter};
///
/// // Replaces: pstree + ad hoc enrichment for thread/env fields
/// let root = std::process::id();
/// let filter = ProcessFilter {
///     cpu_above: Some(1.0),
///     ..Default::default()
/// };
/// let result = sysprims_proc::descendants_with_options(
///     root,
///     2,
///     Some(&filter),
///     ProcessOptions::default().with_threads(),
/// )
/// .unwrap();
/// println!("levels: {}", result.levels.len());
/// ```
pub fn descendants_with_options(
    root_pid: u32,
    max_levels: u32,
    filter: Option<&ProcessFilter>,
    options: ProcessOptions,
) -> SysprimsResult<DescendantsResult> {
    descendants_with_config_and_options(
        DescendantsConfig {
            root_pid,
            max_levels: Some(max_levels),
            filter: filter.cloned(),
            cpu_mode: CpuMode::Lifetime,
            sample_duration: None,
        },
        options,
    )
}

/// Get descendants using explicit traversal configuration.
///
/// # Examples
///
/// ```rust,no_run
/// use std::time::Duration;
/// use sysprims_proc::{CpuMode, DescendantsConfig};
///
/// // Replaces: repeated ps sampling loops for active CPU trees
/// let result = sysprims_proc::descendants_with_config(DescendantsConfig {
///     root_pid: std::process::id(),
///     max_levels: Some(2),
///     filter: None,
///     cpu_mode: CpuMode::Monitor,
///     sample_duration: Some(Duration::from_millis(500)),
/// })
/// .unwrap();
/// println!("total: {}", result.total_found);
/// ```
pub fn descendants_with_config(config: DescendantsConfig) -> SysprimsResult<DescendantsResult> {
    descendants_with_config_and_options(config, ProcessOptions::default())
}

/// Select descendant target PIDs from a traversal result.
///
/// This helper is intended for remediation workflows (for example,
/// `kill-descendants` and `guard_step`) that need to compute a deterministic
/// target set from one traversal snapshot.
///
/// When `cascade` is `false`, the result contains only matched descendant PIDs.
/// When `cascade` is `true`, each matched PID is expanded to include its
/// descendants within the already traversed tree.
///
/// Returned PIDs are sorted, deduplicated, and never include `root_pid`.
pub fn select_descendant_targets(
    result: &DescendantsResult,
    filter: Option<&ProcessFilter>,
    cascade: bool,
) -> Vec<u32> {
    let all_procs: Vec<&ProcessInfo> = result
        .levels
        .iter()
        .flat_map(|l| l.processes.iter())
        .collect();

    let matched_roots: Vec<u32> = all_procs
        .iter()
        .filter(|p| filter.map(|f| f.matches(p)).unwrap_or(true))
        .map(|p| p.pid)
        .collect();

    if !cascade {
        let mut out = matched_roots;
        out.sort_unstable();
        out.dedup();
        out.retain(|&pid| pid != result.root_pid);
        return out;
    }

    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for proc in all_procs {
        children_map.entry(proc.ppid).or_default().push(proc.pid);
    }

    let mut expanded: HashSet<u32> = HashSet::new();
    for root in matched_roots {
        let mut stack = vec![root];
        while let Some(pid) = stack.pop() {
            if !expanded.insert(pid) {
                continue;
            }
            if let Some(children) = children_map.get(&pid) {
                stack.extend(children.iter().copied());
            }
        }
    }

    let mut out: Vec<u32> = expanded.into_iter().collect();
    out.sort_unstable();
    out.retain(|&pid| pid != result.root_pid);
    out
}

/// Rule configuration for one guard evaluation cycle.
#[derive(Debug, Clone)]
pub struct GuardRule {
    /// Root PID used for descendants traversal.
    pub root_pid: u32,

    /// Maximum descendants traversal depth.
    pub max_levels: u32,

    /// Optional descendants filter.
    pub filter: Option<ProcessFilter>,

    /// CPU measurement mode used for `cpu_above` filtering.
    pub cpu_mode: CpuMode,

    /// Optional sampling interval used when `cpu_mode = Monitor`.
    pub sample_duration: Option<Duration>,
}

/// Action configuration for one guard evaluation cycle.
#[derive(Debug, Clone)]
pub enum GuardAction {
    /// Kill descendant processes matching the rule.
    KillDescendants {
        /// Signal number to send.
        signal: i32,
        /// Expand each matched PID to include its descendant subtree.
        cascade: bool,
    },
}

/// Configuration for one guard evaluation cycle.
#[derive(Debug, Clone)]
pub struct GuardConfig {
    /// Rule used to evaluate descendants.
    pub rule: GuardRule,
    /// Action to run after evaluation.
    pub action: GuardAction,
    /// Explicit action gate. Defaults should be false at call sites.
    pub action_enabled: bool,
    /// Hard cap on number of signaled targets when action is enabled.
    pub max_targets: u32,
}

/// Structured output for one guard evaluation cycle.
#[derive(Debug, Clone, Serialize)]
pub struct GuardEvent {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,
    /// Event timestamp (ISO 8601).
    pub timestamp: String,
    /// Platform identifier.
    pub platform: &'static str,
    /// Number of descendants matching the rule filter.
    pub matched: u32,
    /// Number of targets selected for action after safety/cap checks.
    pub targeted: u32,
    /// Number of successful kills in this cycle.
    pub killed: u32,
    /// Number of failed kills in this cycle.
    pub failed: u32,
    /// Number of targets skipped by safety exclusions.
    pub skipped_safety: u32,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
}

/// Execute one guard evaluation cycle.
///
/// This function performs descendants evaluation and optional remediation behind
/// an explicit action gate (`action_enabled`).
pub fn guard_step(config: GuardConfig) -> SysprimsResult<GuardEvent> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if config.rule.root_pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if config.rule.root_pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            config.rule.root_pid, MAX_SAFE_PID
        )));
    }
    if config.max_targets == 0 {
        return Err(SysprimsError::invalid_argument("max_targets must be >= 1"));
    }
    if let Some(f) = config.rule.filter.as_ref() {
        f.validate()?;
    }

    let desc = descendants_with_config_and_options(
        DescendantsConfig {
            root_pid: config.rule.root_pid,
            max_levels: Some(config.rule.max_levels),
            filter: None,
            cpu_mode: config.rule.cpu_mode,
            sample_duration: config.rule.sample_duration,
        },
        ProcessOptions::default(),
    )?;

    let matched_pids = select_descendant_targets(&desc, config.rule.filter.as_ref(), false);
    let matched = matched_pids.len() as u32;

    let (signal, cascade) = match config.action {
        GuardAction::KillDescendants { signal, cascade } => (signal, cascade),
    };

    let mut warnings = Vec::new();
    if !config.action_enabled {
        warnings.push("action disabled; no signals sent".to_string());
        return Ok(GuardEvent {
            schema_id: GUARD_EVENT_V1,
            timestamp: now_rfc3339(),
            platform: get_platform(),
            matched,
            targeted: 0,
            killed: 0,
            failed: 0,
            skipped_safety: 0,
            warnings,
        });
    }

    let mut target_pids = select_descendant_targets(&desc, config.rule.filter.as_ref(), cascade);

    if target_pids.len() > config.max_targets as usize {
        target_pids.truncate(config.max_targets as usize);
        warnings.push(format!(
            "target count capped at max_targets={} for this cycle",
            config.max_targets
        ));
    }

    let self_pid = std::process::id();
    let parent_pid = get_process(self_pid).ok().map(|p| p.ppid);

    let before = target_pids.len();
    target_pids.retain(|&pid| pid != self_pid && pid != 1 && pid != config.rule.root_pid);
    if let Some(ppid) = parent_pid {
        target_pids.retain(|&pid| pid != ppid);
    }
    let skipped_safety = before.saturating_sub(target_pids.len()) as u32;
    if skipped_safety > 0 {
        warnings.push(format!(
            "skipped {} unsafe target(s) (self/PID1/parent/root)",
            skipped_safety
        ));
    }

    if target_pids.is_empty() {
        return Ok(GuardEvent {
            schema_id: GUARD_EVENT_V1,
            timestamp: now_rfc3339(),
            platform: get_platform(),
            matched,
            targeted: 0,
            killed: 0,
            failed: 0,
            skipped_safety,
            warnings,
        });
    }

    let batch = sysprims_signal::kill_many(&target_pids, signal)?;

    Ok(GuardEvent {
        schema_id: GUARD_EVENT_V1,
        timestamp: now_rfc3339(),
        platform: get_platform(),
        matched,
        targeted: target_pids.len() as u32,
        killed: batch.succeeded.len() as u32,
        failed: batch.failed.len() as u32,
        skipped_safety,
        warnings,
    })
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn is_sysprims_binary_name(name: &str) -> bool {
    name == "sysprims" || name.starts_with("sysprims-")
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn guard_discovery_name(cmdline: &[String], fallback_name: &str) -> Option<String> {
    let binary = cmdline.first()?.rsplit('/').next().unwrap_or(fallback_name);
    if !is_sysprims_binary_name(binary) {
        return None;
    }

    let guard_index = cmdline.iter().position(|arg| arg == "guard")?;
    let root_pid = cmdline.get(guard_index + 1)?;
    if root_pid.parse::<u32>().ok()? == 0 {
        return None;
    }

    Some(format!("sysprims-guard:{root_pid}"))
}

#[cfg(target_os = "linux")]
fn set_guard_process_title(root_pid: u32) {
    let title = format!("sysprims-guard:{root_pid}");
    let truncated = title.bytes().take(15).collect::<Vec<_>>();
    if let Ok(c_title) = std::ffi::CString::new(truncated) {
        unsafe {
            libc::prctl(
                libc::PR_SET_NAME,
                c_title.as_ptr() as libc::c_ulong,
                0,
                0,
                0,
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn set_guard_process_title(root_pid: u32) {
    unsafe extern "C" {
        fn pthread_setname_np(name: *const libc::c_char) -> libc::c_int;
    }

    let title = format!("sysprims-guard:{root_pid}");
    let thread_title = std::ffi::CString::new(title.bytes().take(63).collect::<Vec<_>>()).ok();

    unsafe {
        if let Some(name) = thread_title.as_ref() {
            let _ = pthread_setname_np(name.as_ptr());
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn set_guard_process_title(_root_pid: u32) {}

// ============================================================================
// GuardRunner: Managed Guard Loop
// ============================================================================

/// Preset configurations for common guard use cases.
///
/// Presets provide sensible defaults for interval and sample duration.
/// Explicit values always override preset defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardPreset {
    /// Short interval for interactive debugging (3s interval, 2s sample).
    Interactive,
    /// Moderate interval for background monitoring (3m interval, 3s sample).
    Background,
    /// Long interval for lightweight watchdog (5m interval, 5s sample).
    Watchdog,
}

impl GuardPreset {
    /// Default tick interval for this preset.
    pub fn interval(&self) -> Duration {
        match self {
            Self::Interactive => Duration::from_secs(3),
            Self::Background => Duration::from_secs(180),
            Self::Watchdog => Duration::from_secs(300),
        }
    }

    /// Default CPU sample duration for this preset.
    pub fn sample_duration(&self) -> Duration {
        match self {
            Self::Interactive => Duration::from_secs(2),
            Self::Background => Duration::from_secs(3),
            Self::Watchdog => Duration::from_secs(5),
        }
    }
}

/// Configuration for a managed guard loop.
#[derive(Debug, Clone)]
pub struct GuardRunnerConfig {
    /// Per-tick evaluation configuration.
    pub guard: GuardConfig,
    /// Tick interval between evaluations.
    pub interval: Duration,
    /// Maximum number of ticks before auto-stop (None = unlimited).
    pub max_iterations: Option<u64>,
}

/// Summary returned after a guard loop completes.
#[derive(Debug, Clone)]
pub struct GuardRunnerSummary {
    /// Total number of ticks executed.
    pub ticks: u64,
    /// Reason the loop stopped.
    pub stop_reason: StopReason,
}

/// Why the guard loop stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopReason {
    /// Received SIGINT or SIGTERM.
    Signal,
    /// Reached max_iterations limit.
    MaxIterations,
    /// Stopped via [`GuardStopHandle::stop()`].
    Requested,
}

/// Cloneable, thread-safe handle for stopping a running guard loop.
///
/// Obtain via [`GuardRunner::stop_handle()`] before calling [`GuardRunner::run()`].
/// Can be sent to another thread, stored in a signal handler, or used from
/// an async runtime to request graceful shutdown.
///
/// # Example
///
/// ```no_run
/// use std::time::Duration;
/// use sysprims_proc::{
///     GuardRunnerConfig, GuardRunner, GuardConfig, GuardRule, GuardAction,
///     CpuMode,
/// };
///
/// let config = GuardRunnerConfig {
///     guard: GuardConfig {
///         rule: GuardRule {
///             root_pid: 12345,
///             max_levels: u32::MAX,
///             filter: None,
///             cpu_mode: CpuMode::Lifetime,
///             sample_duration: None,
///         },
///         action: GuardAction::KillDescendants { signal: 15, cascade: false },
///         action_enabled: false,
///         max_targets: 8,
///     },
///     interval: Duration::from_secs(5),
///     max_iterations: None,
/// };
///
/// let mut runner = GuardRunner::new(config).unwrap();
/// let handle = runner.stop_handle();
///
/// // Stop from another thread after 30 seconds
/// std::thread::spawn(move || {
///     std::thread::sleep(Duration::from_secs(30));
///     handle.stop();
/// });
///
/// let summary = runner.run(|event| {
///     println!("matched={}", event.matched);
/// }, |_tick, err| {
///     eprintln!("error: {err}");
/// }).unwrap();
/// // summary.stop_reason == StopReason::Requested
/// ```
#[derive(Clone)]
pub struct GuardStopHandle {
    /// Programmatic stop flag — set by stop(), distinct from signal flag.
    requested: Arc<std::sync::atomic::AtomicBool>,
    /// Stops the runner's `GuardSignals`: sets its stop flag and stops its
    /// signal manager.
    signals: guard::GuardStopRequest,
}

impl GuardStopHandle {
    /// Request the guard loop to stop gracefully.
    ///
    /// The loop will finish the current tick and then exit with
    /// [`StopReason::Requested`].
    pub fn stop(&self) {
        self.requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Set the GuardSignals stop flag so should_stop() returns true, and
        // stop the signal manager.
        self.signals.stop();
    }
}

impl std::fmt::Debug for GuardStopHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardStopHandle")
            .field(
                "requested",
                &self.requested.load(std::sync::atomic::Ordering::SeqCst),
            )
            .finish()
    }
}

/// Managed guard loop with signal handling and drift-free scheduling.
///
/// `GuardRunner` wraps `guard_step()` in a tick loop with `GuardSignals`
/// for clean shutdown and `Tick` for drift-free scheduling.
///
/// # Usage
///
/// 1. Create with [`GuardRunner::new()`]
/// 2. Obtain a [`GuardStopHandle`] via [`stop_handle()`](Self::stop_handle)
///    (optional — only needed for programmatic stop from another thread)
/// 3. Call [`run()`](Self::run) — blocks until signal, max_iterations, or stop handle
///
/// # Example
///
/// ```no_run
/// use std::time::Duration;
/// use sysprims_proc::{
///     GuardRunnerConfig, GuardRunner, GuardConfig, GuardRule, GuardAction,
///     CpuMode,
/// };
///
/// let config = GuardRunnerConfig {
///     guard: GuardConfig {
///         rule: GuardRule {
///             root_pid: 12345,
///             max_levels: u32::MAX,
///             filter: None,
///             cpu_mode: CpuMode::Lifetime,
///             sample_duration: None,
///         },
///         action: GuardAction::KillDescendants { signal: 15, cascade: false },
///         action_enabled: false,
///         max_targets: 8,
///     },
///     interval: Duration::from_secs(60),
///     max_iterations: Some(10),
/// };
///
/// let mut runner = GuardRunner::new(config).unwrap();
/// let summary = runner.run(|event| {
///     println!("matched={}", event.matched);
/// }, |_tick, err| {
///     eprintln!("error: {err}");
/// }).unwrap();
/// println!("stopped after {} ticks: {:?}", summary.ticks, summary.stop_reason);
/// ```
pub struct GuardRunner {
    config: GuardRunnerConfig,
    signals: guard::GuardSignals,
    tick: time::Tick,
    /// Tracks whether stop was requested programmatically (vs signal).
    stop_requested: Arc<std::sync::atomic::AtomicBool>,
}

impl GuardRunner {
    /// Create a new runner. Sets up signal handlers and tick scheduler.
    ///
    /// Does not start the loop — call [`run()`](Self::run) to begin.
    ///
    /// Only one runner (one [`GuardSignals`](guard::GuardSignals)) can be
    /// alive in a process at a time; creating a second one while the first
    /// is alive fails. See [`guard::GuardSignals`] for signal behaviour,
    /// including the double-tap Ctrl+C exit (code 130).
    pub fn new(config: GuardRunnerConfig) -> SysprimsResult<Self> {
        let tick = time::Tick::new(config.interval)?;
        let signals = guard::GuardSignals::start()?;
        Ok(Self {
            config,
            signals,
            tick,
            stop_requested: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Get a cloneable stop handle for this runner.
    ///
    /// The handle can be sent to another thread and used to request
    /// graceful shutdown while [`run()`](Self::run) is active.
    pub fn stop_handle(&self) -> GuardStopHandle {
        GuardStopHandle {
            requested: Arc::clone(&self.stop_requested),
            signals: self.signals.stop_handle(),
        }
    }

    /// Run the guard loop, calling `on_event` after each tick.
    ///
    /// Blocks until a shutdown signal, `max_iterations`, or
    /// [`GuardStopHandle::stop()`].
    ///
    /// Errors from individual `guard_step()` calls are passed to `on_error`;
    /// the loop continues unless stopped.
    pub fn run<F, E>(
        &mut self,
        mut on_event: F,
        mut on_error: E,
    ) -> SysprimsResult<GuardRunnerSummary>
    where
        F: FnMut(&GuardEvent),
        E: FnMut(u64, &SysprimsError),
    {
        let mut tick_count: u64 = 0;

        set_guard_process_title(self.config.guard.rule.root_pid);

        while !self.signals.should_stop() {
            match guard_step(self.config.guard.clone()) {
                Ok(event) => {
                    tick_count += 1;
                    on_event(&event);
                }
                Err(e) => {
                    tick_count += 1;
                    on_error(tick_count, &e);
                }
            }

            // Check max_iterations
            if let Some(max) = self.config.max_iterations {
                if tick_count >= max {
                    return Ok(GuardRunnerSummary {
                        ticks: tick_count,
                        stop_reason: StopReason::MaxIterations,
                    });
                }
            }

            // Check stop flag before sleeping (signal may arrive during tick)
            if self.signals.should_stop() {
                break;
            }

            self.tick.sleep_until_next();
        }

        let reason = if self
            .stop_requested
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            StopReason::Requested
        } else {
            StopReason::Signal
        };

        Ok(GuardRunnerSummary {
            ticks: tick_count,
            stop_reason: reason,
        })
    }

    /// Access the underlying signal controller (for testing).
    pub fn signals(&self) -> &guard::GuardSignals {
        &self.signals
    }
}

// ============================================================================
// Ancestors API
// ============================================================================

/// Result of an ancestors traversal.
#[derive(Debug, Clone, Serialize)]
pub struct AncestorsResult {
    /// Schema identifier for version detection.
    pub schema_id: &'static str,

    /// ISO 8601 timestamp.
    pub timestamp: String,

    /// Platform identifier.
    pub platform: &'static str,

    /// Starting PID that was queried.
    pub pid: u32,

    /// Ancestor chain from the starting PID upward (pid -> parent -> grandparent -> ...).
    pub chain: Vec<ProcessInfo>,

    /// Non-fatal warnings (loop detected, permission denied, etc.).
    pub warnings: Vec<String>,
}

/// Walk the parent chain from `pid` upward, collecting process info at each step.
///
/// Stops when:
/// - PID becomes 0 or 1 (init/launchd)
/// - `max_depth` is reached
/// - A process is not found or permission is denied (recorded as warning)
/// - A loop is detected (PID repeats)
///
/// The starting PID itself is included as the first element of the chain.
///
/// # Errors
///
/// - `InvalidArgument` if `pid` is 0 or exceeds `i32::MAX`
/// - `NotFound` if the starting PID does not exist
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::{ancestors, ProcessOptions};
///
/// let result = sysprims_proc::ancestors(std::process::id(), 10, ProcessOptions::default()).unwrap();
/// for p in &result.chain {
///     println!("PID {} ({})", p.pid, p.name);
/// }
/// ```
pub fn ancestors(
    pid: u32,
    max_depth: u32,
    options: ProcessOptions,
) -> SysprimsResult<AncestorsResult> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    validate_process_options(&options)?;

    let mut chain = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let mut current_pid = pid;

    for depth in 0..=max_depth {
        if !seen.insert(current_pid) {
            warnings.push(format!(
                "loop detected: PID {} already visited at depth {}",
                current_pid, depth
            ));
            break;
        }

        match get_process_with_options(current_pid, options) {
            Ok(info) => {
                let next_pid = info.ppid;
                chain.push(info);

                // Stop at init/launchd (PID 0 or 1) or if ppid == self (root process)
                if next_pid == 0 || next_pid == 1 || next_pid == current_pid {
                    // Include PID 1 in chain if we can read it
                    if next_pid == 1 && current_pid != 1 {
                        match get_process_with_options(1, options) {
                            Ok(init_info) => chain.push(init_info),
                            Err(_) => {
                                warnings.push("could not read init/launchd (PID 1)".to_string());
                            }
                        }
                    }
                    break;
                }

                current_pid = next_pid;
            }
            Err(e) => {
                if depth == 0 {
                    // Starting PID must exist
                    return Err(e);
                }
                warnings.push(format!(
                    "ancestor walk stopped at PID {}: {}",
                    current_pid, e
                ));
                break;
            }
        }
    }

    Ok(AncestorsResult {
        schema_id: ANCESTORS_RESULT_V1,
        timestamp: now_rfc3339(),
        platform: get_platform(),
        pid,
        chain,
        warnings,
    })
}

/// Get descendants using explicit traversal configuration and optional extended fields.
///
/// # Examples
///
/// ```rust,no_run
/// use sysprims_proc::{CpuMode, DescendantsConfig, ProcessOptions};
///
/// // Replaces: custom parent-child map logic plus ps parsing
/// let result = sysprims_proc::descendants_with_config_and_options(
///     DescendantsConfig {
///         root_pid: std::process::id(),
///         max_levels: Some(1),
///         filter: None,
///         cpu_mode: CpuMode::Lifetime,
///         sample_duration: None,
///     },
///     ProcessOptions::default().with_threads(),
/// )
/// .unwrap();
/// println!("{}", result.matched_by_filter);
/// ```
pub fn descendants_with_config_and_options(
    config: DescendantsConfig,
    options: ProcessOptions,
) -> SysprimsResult<DescendantsResult> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if config.root_pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if config.root_pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            config.root_pid, MAX_SAFE_PID
        )));
    }

    validate_process_options(&options)?;

    if let Some(f) = config.filter.as_ref() {
        f.validate()?;
    }

    // Verify root exists before any traversal/sampling work.
    let _ = get_process_with_options(config.root_pid, options)?;

    // Snapshot for consistent traversal; monitor mode samples at the snapshot level.
    let snap = snapshot_for_descendants(options, config.cpu_mode, config.sample_duration)?;

    // Build parent → children map.
    let mut children_map: HashMap<u32, Vec<ProcessInfo>> = HashMap::new();
    for proc in snap.processes {
        children_map.entry(proc.ppid).or_default().push(proc);
    }

    // BFS traversal.
    let mut levels: Vec<DescendantsLevel> = Vec::new();
    let mut current_pids = vec![config.root_pid];
    let mut total_found: usize = 0;
    let max_levels = config.max_levels.unwrap_or(u32::MAX);

    for depth in 1..=max_levels {
        let mut level_procs = Vec::new();
        let mut next_pids = Vec::new();

        for &pid in &current_pids {
            if let Some(children) = children_map.get(&pid) {
                for child in children {
                    level_procs.push(child.clone());
                    next_pids.push(child.pid);
                }
            }
        }

        if level_procs.is_empty() {
            break;
        }

        total_found += level_procs.len();
        levels.push(DescendantsLevel {
            level: depth,
            processes: level_procs,
        });
        current_pids = next_pids;
    }

    // Apply filter if provided.
    let mut matched_by_filter = total_found;
    if let Some(f) = config.filter.as_ref() {
        for level in &mut levels {
            level.processes.retain(|p| f.matches(p));
        }
        matched_by_filter = levels.iter().map(|l| l.processes.len()).sum();
        // Remove empty levels after filtering.
        levels.retain(|l| !l.processes.is_empty());
    }

    Ok(DescendantsResult {
        schema_id: match config.cpu_mode {
            CpuMode::Lifetime => DESCENDANTS_RESULT_V1,
            CpuMode::Monitor => DESCENDANTS_RESULT_SAMPLED_V1,
        },
        root_pid: config.root_pid,
        max_levels,
        levels,
        total_found,
        matched_by_filter,
        timestamp: now_rfc3339(),
        platform: get_platform(),
    })
}

fn snapshot_for_descendants(
    options: ProcessOptions,
    cpu_mode: CpuMode,
    sample_duration: Option<Duration>,
) -> SysprimsResult<ProcessSnapshot> {
    match cpu_mode {
        CpuMode::Lifetime => snapshot_with_options(options),
        CpuMode::Monitor => {
            let sample = sample_duration.unwrap_or_else(|| Duration::from_secs(1));
            snapshot_with_sampled_cpu(options, sample)
        }
    }
}

fn snapshot_with_sampled_cpu(
    options: ProcessOptions,
    sample_duration: Duration,
) -> SysprimsResult<ProcessSnapshot> {
    if sample_duration.is_zero() {
        return Err(SysprimsError::invalid_argument(
            "sample duration must be > 0",
        ));
    }

    let snap0 = snapshot_with_options(options)?;
    let mut t0 = HashMap::<u32, (Option<u64>, u64)>::new();
    for p in &snap0.processes {
        if let Ok(cpu_ns) = cpu_total_time_ns(p.pid) {
            t0.insert(p.pid, (p.start_time_unix_ms, cpu_ns));
        }
    }

    std::thread::sleep(sample_duration);

    let mut snap1 = snapshot_with_options(options)?;
    let dt_ns = sample_duration.as_nanos() as f64;
    if dt_ns > 0.0 {
        for p in &mut snap1.processes {
            if let Some((start0, cpu0)) = t0.get(&p.pid) {
                // PID reuse guard: only compute if start time matches.
                if start0.is_some()
                    && p.start_time_unix_ms.is_some()
                    && start0 != &p.start_time_unix_ms
                {
                    continue;
                }

                if let Ok(cpu1) = cpu_total_time_ns(p.pid) {
                    let delta = cpu1.saturating_sub(*cpu0) as f64;
                    p.cpu_percent = (delta / dt_ns) * 100.0;
                }
            }
        }
    }

    // Sampled CPU semantics can exceed 100 on multi-core.
    snap1.schema_id = PROCESS_INFO_SAMPLED_V1;
    Ok(snap1)
}

/// Wait for a PID to exit, up to the provided timeout.
///
/// Returns:
/// - `Ok` with `timed_out=true` if the process did not exit in time.
/// - `Ok` with `exited=true` if the process was observed to have exited.
/// - `Err(NotFound)` if the PID does not exist at the time of the first check.
/// - `Err(PermissionDenied)` if the platform forbids even querying liveness.
///
/// # Examples
///
/// ```rust,no_run
/// use std::time::Duration;
///
/// // Replaces: while kill -0 <pid>; do sleep ...; done
/// let res = sysprims_proc::wait_pid(std::process::id(), Duration::from_millis(1)).unwrap();
/// println!("timed_out: {}", res.timed_out);
/// ```
pub fn wait_pid(pid: u32, timeout: Duration) -> SysprimsResult<WaitPidResult> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    platform::wait_pid_impl(pid, timeout)
}

/// Report whether a PID refers to a live (non-zombie) process.
///
/// This is the portable answer to "did the process I just signalled actually
/// stop running?". It normalizes a divergence that [`get_process`] exposes: an
/// exited-but-unreaped child is a *zombie* still present in the process table on
/// Linux but is typically already unreadable on macOS. `is_live` returns `false`
/// for a zombie on every platform. Windows has no Unix-style zombie, so a PID is
/// simply live or gone.
///
/// To keep that answer portable, this predicate treats a present-but-unreadable
/// PID (the state a killed-but-unreaped child reaches on macOS) as *not live*.
/// That is a deliberate liveness bias for the kill-then-check pattern, not a
/// diagnostic: when you need a process's full record, use [`get_process`] and
/// inspect [`ProcessInfo::state`] directly.
///
/// This is a single-shot probe (no waiting). To block until exit, use
/// [`wait_pid`]; for "is every trace of the process gone?" use [`is_fully_gone`].
///
/// This answers liveness at a PID *slot*, not process *identity*: PIDs are
/// reused, so this is not a security or identity boundary. It is safe for the
/// "did the child I just signalled stop?" pattern because the parent holds the
/// unreaped slot until it reaps, so the PID cannot recycle underneath the check.
///
/// # Errors
///
/// - `InvalidArgument` for PID 0 or a PID above `i32::MAX` (rejected before any
///   platform probe, per the PID-safety rule in ADR-0011).
/// - `PermissionDenied` if the platform forbids querying the PID. This is rare
///   for caller-owned children (the primary use case), which are always
///   queryable by their parent.
///
/// # Examples
///
/// ```rust,no_run
/// // Replaces: kill -0 <pid> plus a zombie-state check
/// assert!(sysprims_proc::is_live(std::process::id()).unwrap());
/// ```
pub fn is_live(pid: u32) -> SysprimsResult<bool> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    Ok(platform::liveness_impl(pid)? == Liveness::Live)
}

/// Report whether a PID has no observable process record (fully gone).
///
/// Unlike [`is_live`], this distinguishes a *zombie* (exited but not yet reaped)
/// from a *fully reaped* process: a zombie is neither live nor fully gone, so
/// `is_fully_gone` returns `false` for it. Use this when a test or supervisor
/// needs to assert that cleanup has completed and the PID slot is free.
///
/// This is a single-shot probe (no waiting).
///
/// # Errors
///
/// - `InvalidArgument` for PID 0 or a PID above `i32::MAX` (rejected before any
///   platform probe, per the PID-safety rule in ADR-0011).
/// - `PermissionDenied` if the platform forbids querying the PID (the process
///   exists but cannot be classified).
///
/// # Examples
///
/// ```rust,no_run
/// let pid = std::process::id();
/// assert!(!sysprims_proc::is_fully_gone(pid).unwrap());
/// ```
pub fn is_fully_gone(pid: u32) -> SysprimsResult<bool> {
    const MAX_SAFE_PID: u32 = i32::MAX as u32;

    if pid == 0 {
        return Err(SysprimsError::invalid_argument("PID 0 is not valid"));
    }
    if pid > MAX_SAFE_PID {
        return Err(SysprimsError::invalid_argument(format!(
            "PID {} exceeds maximum safe value {}",
            pid, MAX_SAFE_PID
        )));
    }
    Ok(platform::liveness_impl(pid)? == Liveness::Gone)
}

// ============================================================================
// Helpers
// ============================================================================

fn make_port_snapshot(bindings: Vec<PortBinding>, warnings: Vec<String>) -> PortBindingsSnapshot {
    let mut warnings = warnings;
    if bindings.is_empty() {
        warnings.push("No listening ports found".to_string());
    }

    PortBindingsSnapshot {
        schema_id: PORT_BINDINGS_V1,
        timestamp: now_rfc3339(),
        platform: get_platform(),
        bindings,
        warnings,
    }
}

fn make_fd_snapshot(pid: u32, fds: Vec<FdInfo>, warnings: Vec<String>) -> FdSnapshot {
    FdSnapshot {
        schema_id: FD_SNAPSHOT_V1,
        timestamp: now_rfc3339(),
        platform: get_platform(),
        pid,
        fds,
        warnings,
    }
}

// Timestamp generation consolidated in sysprims_core::time::now_rfc3339()

/// Create a ProcessSnapshot with the standard schema ID.
fn make_snapshot(processes: Vec<ProcessInfo>) -> ProcessSnapshot {
    ProcessSnapshot {
        schema_id: PROCESS_INFO_V1,
        timestamp: now_rfc3339(),
        processes,
    }
}

fn make_wait_pid_result(
    pid: u32,
    exited: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    warnings: Vec<String>,
) -> WaitPidResult {
    WaitPidResult {
        schema_id: WAIT_PID_RESULT_V1,
        timestamp: now_rfc3339(),
        platform: get_platform(),
        pid,
        exited,
        timed_out,
        exit_code,
        warnings,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::thread;

    #[test]
    fn test_snapshot_not_empty() {
        let snap = snapshot().unwrap();
        assert!(
            !snap.processes.is_empty(),
            "Snapshot should contain processes"
        );
    }

    #[test]
    fn test_snapshot_has_schema_id() {
        let snap = snapshot().unwrap();
        assert_eq!(snap.schema_id, PROCESS_INFO_V1);
        assert!(snap.schema_id.contains("process-info"));
    }

    #[test]
    fn test_snapshot_has_timestamp() {
        let snap = snapshot().unwrap();
        assert!(!snap.timestamp.is_empty());
        // Should be RFC3339 format
        assert!(snap.timestamp.contains('T'));
        assert!(snap.timestamp.contains('Z') || snap.timestamp.contains('+'));
    }

    #[test]
    #[cfg(unix)]
    fn test_snapshot_has_processes() {
        // On macOS with SIP, we may only see user-owned processes
        // On Linux without root, we may also be restricted
        // Just verify we get a reasonable number of processes
        let snap = snapshot().unwrap();

        // We should at least see our own process
        let own_pid = std::process::id();
        let has_self = snap.processes.iter().any(|p| p.pid == own_pid);
        assert!(has_self, "Snapshot should include our own process");

        // We should see at least a few processes
        assert!(
            snap.processes.len() >= 3,
            "Should have at least a few visible processes, got {}",
            snap.processes.len()
        );
    }

    #[test]
    fn test_get_self() {
        let pid = std::process::id();
        let info = get_process(pid).unwrap();
        assert_eq!(info.pid, pid);
        assert!(!info.name.is_empty(), "Process should have a name");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_own_process_has_cmdline() {
        let snap = snapshot().unwrap();
        let own_pid = std::process::id();
        let own_proc = snap
            .processes
            .iter()
            .find(|p| p.pid == own_pid)
            .expect("Should find own process in snapshot");
        assert!(
            !own_proc.cmdline.is_empty(),
            "Own process should have cmdline, got empty"
        );
    }

    #[test]
    fn test_get_self_has_valid_fields() {
        let pid = std::process::id();
        let info = get_process(pid).unwrap();

        // CPU percent should be in valid range
        assert!(info.cpu_percent >= 0.0);
        assert!(info.cpu_percent <= 100.0);

        // Memory should be non-zero for running process
        // Note: Don't require this as some systems may report 0
        assert!(info.memory_kb < u64::MAX);

        // Identity fields are best-effort; if present, they should be reasonable.
        if let Some(ms) = info.start_time_unix_ms {
            assert!(ms > 0);
        }
        if let Some(ref exe) = info.exe_path {
            assert!(!exe.is_empty());
        }

        // State should be running (we're executing)
        // Note: Windows reports Unknown as it doesn't expose process state simply
        assert!(
            info.state == ProcessState::Running
                || info.state == ProcessState::Sleeping
                || info.state == ProcessState::Unknown,
            "Test process should be running, sleeping, or unknown (Windows)"
        );
    }

    #[test]
    fn test_wait_pid_self_times_out() {
        let pid = std::process::id();
        let r = wait_pid(pid, Duration::from_millis(1)).unwrap();
        assert_eq!(r.pid, pid);
        assert!(r.timed_out);
        assert!(!r.exited);
    }

    /// ADR-0011: every public pid-taking entrypoint must reject PID 0 and PIDs
    /// above `i32::MAX` *before* any `pid as pid_t` cast could produce a
    /// negative/broadcast PID. These inputs must never reach a syscall.
    #[test]
    fn pid_taking_entrypoints_reject_unsafe_pids() {
        let over_max = (i32::MAX as u32) + 1;
        for &pid in &[0u32, over_max, u32::MAX] {
            assert!(
                matches!(get_process(pid), Err(SysprimsError::InvalidArgument { .. })),
                "get_process must reject unsafe PID {pid}"
            );
            assert!(
                matches!(
                    wait_pid(pid, Duration::from_millis(1)),
                    Err(SysprimsError::InvalidArgument { .. })
                ),
                "wait_pid must reject unsafe PID {pid}"
            );
            assert!(
                matches!(
                    cpu_total_time_ns(pid),
                    Err(SysprimsError::InvalidArgument { .. })
                ),
                "cpu_total_time_ns must reject unsafe PID {pid}"
            );
            assert!(
                matches!(
                    memory_footprint_bytes(pid),
                    Err(SysprimsError::InvalidArgument { .. })
                ),
                "memory_footprint_bytes must reject unsafe PID {pid}"
            );
        }
    }

    #[test]
    fn test_memory_footprint_bytes_self() {
        let pid = std::process::id();
        let footprint = memory_footprint_bytes(pid).unwrap();
        assert!(footprint > 0, "self physical footprint must be > 0");
    }

    #[test]
    fn test_memory_footprint_bytes_nonexistent_pid() {
        let result = memory_footprint_bytes(99_999_999);
        assert!(
            matches!(
                result,
                Err(SysprimsError::NotFound { .. } | SysprimsError::PermissionDenied { .. })
            ),
            "unexpected result for nonexistent PID: {result:?}"
        );
    }

    #[test]
    fn test_filter_by_name_contains() {
        // Filter for our own test process
        let filter = ProcessFilter {
            name_contains: Some("sysprims".into()),
            ..Default::default()
        };
        let snap = snapshot_filtered(&filter).unwrap();

        for proc in &snap.processes {
            assert!(
                proc.name.to_lowercase().contains("sysprims"),
                "Filtered process '{}' should contain 'sysprims'",
                proc.name
            );
        }
    }

    #[test]
    fn test_guard_discovery_name_matches_guard_cmdline() {
        let cmdline = vec![
            "/usr/local/bin/sysprims".to_string(),
            "guard".to_string(),
            "27776".to_string(),
            "--preset".to_string(),
            "watchdog".to_string(),
        ];

        assert_eq!(
            guard_discovery_name(&cmdline, "sysprims"),
            Some("sysprims-guard:27776".to_string())
        );
    }

    #[test]
    fn test_guard_discovery_name_ignores_non_guard_cmdline() {
        let cmdline = vec![
            "/usr/local/bin/sysprims".to_string(),
            "pstat".to_string(),
            "--json".to_string(),
        ];

        assert_eq!(guard_discovery_name(&cmdline, "sysprims"), None);
    }

    #[test]
    fn test_guard_discovery_name_rejects_invalid_root_pid() {
        let cmdline = vec![
            "/usr/local/bin/sysprims".to_string(),
            "guard".to_string(),
            "not-a-pid".to_string(),
        ];

        assert_eq!(guard_discovery_name(&cmdline, "sysprims"), None);
    }

    #[test]
    fn test_filter_by_pid() {
        let my_pid = std::process::id();
        let filter = ProcessFilter {
            pid_in: Some(vec![my_pid]),
            ..Default::default()
        };
        let snap = snapshot_filtered(&filter).unwrap();

        assert_eq!(snap.processes.len(), 1);
        assert_eq!(snap.processes[0].pid, my_pid);
    }

    #[test]
    fn test_filter_validation_cpu_range() {
        let filter = ProcessFilter {
            cpu_above: Some(150.0),
            ..Default::default()
        };
        let result = filter.validate();
        assert!(result.is_err());

        let filter = ProcessFilter {
            cpu_above: Some(-1.0),
            ..Default::default()
        };
        let result = filter.validate();
        assert!(result.is_err());

        let filter = ProcessFilter {
            cpu_above: Some(50.0),
            ..Default::default()
        };
        let result = filter.validate();
        assert!(result.is_ok());
    }

    #[test]
    fn test_nonexistent_pid() {
        // Use a very high PID that shouldn't exist
        let result = get_process(99999999);
        assert!(
            matches!(result, Err(SysprimsError::NotFound { .. })),
            "Should return NotFound for nonexistent PID"
        );
    }

    #[test]
    fn test_invalid_pid_zero() {
        let result = get_process(0);
        assert!(
            matches!(result, Err(SysprimsError::InvalidArgument { .. })),
            "PID 0 should be invalid"
        );
    }

    #[test]
    fn test_cpu_normalized() {
        let snap = snapshot().unwrap();
        for proc in &snap.processes {
            assert!(
                proc.cpu_percent >= 0.0,
                "CPU percent for PID {} should be >= 0",
                proc.pid
            );
            assert!(
                proc.cpu_percent <= 100.0,
                "CPU percent for PID {} should be <= 100, got {}",
                proc.pid,
                proc.cpu_percent
            );
        }
    }

    #[test]
    fn test_process_state_serialization() {
        // Test that states serialize to snake_case
        let json = serde_json::to_string(&ProcessState::Running).unwrap();
        assert_eq!(json, "\"running\"");

        let json = serde_json::to_string(&ProcessState::Sleeping).unwrap();
        assert_eq!(json, "\"sleeping\"");

        let json = serde_json::to_string(&ProcessState::Zombie).unwrap();
        assert_eq!(json, "\"zombie\"");
    }

    #[test]
    fn test_filter_deserialization() {
        let json = r#"{"name_contains": "test", "cpu_above": 5.0}"#;
        let filter: ProcessFilter = serde_json::from_str(json).unwrap();
        assert_eq!(filter.name_contains, Some("test".to_string()));
        assert_eq!(filter.cpu_above, Some(5.0));
    }

    #[test]
    fn test_filter_unknown_field_rejected() {
        let json = r#"{"unknown_field": "value"}"#;
        let result: Result<ProcessFilter, _> = serde_json::from_str(json);
        assert!(result.is_err(), "Unknown fields should be rejected");
    }

    #[test]
    fn test_port_filter_unknown_field_rejected() {
        let json = r#"{"unknown_field": true}"#;
        let result: Result<PortFilter, _> = serde_json::from_str(json);
        assert!(result.is_err(), "Unknown fields should be rejected");
    }

    #[test]
    fn test_port_filter_schema_id() {
        assert!(PortFilter::schema_id().contains("port-filter"));
    }

    #[test]
    fn test_process_options_builder() {
        let opts = ProcessOptions::default();
        assert!(!opts.include_env);
        assert!(!opts.include_threads);

        let opts = ProcessOptions::default().with_env().with_threads();
        assert!(opts.include_env);
        assert!(opts.include_threads);
    }

    #[test]
    fn test_get_process_with_default_options_has_no_proc_ext_fields() {
        let pid = std::process::id();
        let info = get_process_with_options(pid, ProcessOptions::default()).unwrap();
        assert!(info.env.is_none());
        assert!(info.thread_count.is_none());
    }

    #[test]
    #[cfg(feature = "proc_ext")]
    fn test_get_process_with_threads_populates_thread_count() {
        let pid = std::process::id();
        let info = get_process_with_options(pid, ProcessOptions::default().with_threads()).unwrap();
        assert!(info.thread_count.is_some());
    }

    #[test]
    #[cfg(all(feature = "proc_ext", unix))]
    fn test_get_process_with_env_populates_env_map() {
        let pid = std::process::id();
        let info = get_process_with_options(pid, ProcessOptions::default().with_env()).unwrap();
        assert!(info.env.is_some());
    }

    #[test]
    #[cfg(not(feature = "proc_ext"))]
    fn test_proc_ext_options_rejected_when_feature_disabled() {
        let pid = std::process::id();
        let err = get_process_with_options(pid, ProcessOptions::default().with_env()).unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
    }

    #[test]
    fn test_descendants_with_config_lifetime_self() {
        let pid = std::process::id();
        let config = DescendantsConfig {
            root_pid: pid,
            max_levels: Some(1),
            filter: None,
            cpu_mode: CpuMode::Lifetime,
            sample_duration: None,
        };

        let result = descendants_with_config(config).unwrap();
        assert_eq!(result.root_pid, pid);
        assert_eq!(result.max_levels, 1);
    }

    #[test]
    fn test_descendants_with_config_monitor_self() {
        let pid = std::process::id();
        let config = DescendantsConfig {
            root_pid: pid,
            max_levels: Some(1),
            filter: None,
            cpu_mode: CpuMode::Monitor,
            sample_duration: Some(Duration::from_millis(1)),
        };

        let result = descendants_with_config(config).unwrap();
        assert_eq!(result.schema_id, DESCENDANTS_RESULT_SAMPLED_V1);
        assert_eq!(result.root_pid, pid);
        assert_eq!(result.max_levels, 1);
    }

    #[test]
    fn test_descendants_with_config_monitor_zero_sample_rejected() {
        let config = DescendantsConfig {
            root_pid: std::process::id(),
            max_levels: Some(1),
            filter: None,
            cpu_mode: CpuMode::Monitor,
            sample_duration: Some(Duration::ZERO),
        };

        let err = descendants_with_config(config).unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
    }

    #[test]
    fn test_descendants_with_config_invalid_pid_zero_rejected_before_sampling() {
        let config = DescendantsConfig {
            root_pid: 0,
            max_levels: Some(1),
            filter: None,
            cpu_mode: CpuMode::Monitor,
            sample_duration: Some(Duration::from_secs(1)),
        };

        let err = descendants_with_config(config).unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
    }

    #[test]
    fn test_snapshot_json_output() {
        let snap = snapshot().unwrap();
        let json = serde_json::to_string_pretty(&snap).unwrap();

        // Verify JSON structure
        assert!(json.contains("\"schema_id\""));
        assert!(json.contains("\"timestamp\""));
        assert!(json.contains("\"processes\""));
        assert!(json.contains(PROCESS_INFO_V1));
    }

    fn test_process(pid: u32, ppid: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            name: name.to_string(),
            user: None,
            cpu_percent: 0.0,
            memory_kb: 0,
            elapsed_seconds: 0,
            start_time_unix_ms: None,
            exe_path: None,
            state: ProcessState::Running,
            cmdline: vec![],
            env: None,
            thread_count: None,
            controlling_tty: None,
        }
    }

    fn test_descendants_tree() -> DescendantsResult {
        DescendantsResult {
            schema_id: DESCENDANTS_RESULT_V1,
            root_pid: 10,
            max_levels: 10,
            levels: vec![
                DescendantsLevel {
                    level: 1,
                    processes: vec![test_process(11, 10, "helper"), test_process(12, 10, "db")],
                },
                DescendantsLevel {
                    level: 2,
                    processes: vec![
                        test_process(13, 11, "child-a"),
                        test_process(14, 12, "child-b"),
                    ],
                },
            ],
            total_found: 4,
            matched_by_filter: 4,
            timestamp: "1970-01-01T00:00:00Z".to_string(),
            platform: get_platform(),
        }
    }

    fn spawn_sleep_child() -> Child {
        #[cfg(unix)]
        {
            Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sleep child")
        }

        #[cfg(windows)]
        {
            Command::new("cmd")
                .args(["/C", "ping -n 60 127.0.0.1 >NUL"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn ping child")
        }
    }

    fn guard_step_retry(config: &GuardConfig, attempts: usize, delay_ms: u64) -> GuardEvent {
        let mut last = None;
        for attempt in 0..attempts {
            let event = guard_step(config.clone()).expect("guard_step should succeed");
            let ready = if config.action_enabled {
                event.targeted > 0 && (event.killed > 0 || event.failed > 0)
            } else {
                true
            };
            if ready {
                return event;
            }
            last = Some(event);
            if attempt + 1 < attempts {
                thread::sleep(Duration::from_millis(delay_ms));
            }
        }
        last.expect("guard_step retry should record an event")
    }

    #[test]
    fn test_select_descendant_targets_non_cascade() {
        let result = test_descendants_tree();
        let filter = ProcessFilter {
            name_contains: Some("helper".to_string()),
            ..Default::default()
        };

        let targets = select_descendant_targets(&result, Some(&filter), false);
        assert_eq!(targets, vec![11]);
    }

    #[test]
    fn test_select_descendant_targets_cascade() {
        let result = test_descendants_tree();
        let filter = ProcessFilter {
            name_contains: Some("helper".to_string()),
            ..Default::default()
        };

        let targets = select_descendant_targets(&result, Some(&filter), true);
        assert_eq!(targets, vec![11, 13]);
    }

    #[test]
    fn test_guard_step_action_disabled_emits_event() {
        let cfg = GuardConfig {
            rule: GuardRule {
                root_pid: std::process::id(),
                max_levels: 1,
                filter: None,
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            },
            action: GuardAction::KillDescendants {
                signal: 15,
                cascade: false,
            },
            action_enabled: false,
            max_targets: 32,
        };

        let event = guard_step(cfg).unwrap();
        assert_eq!(event.schema_id, GUARD_EVENT_V1);
        assert_eq!(event.targeted, 0);
        assert_eq!(event.killed, 0);
        assert_eq!(event.failed, 0);
        assert!(event.warnings.iter().any(|w| w.contains("action disabled")));
    }

    #[test]
    fn test_guard_step_rejects_zero_max_targets() {
        let cfg = GuardConfig {
            rule: GuardRule {
                root_pid: std::process::id(),
                max_levels: 1,
                filter: None,
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            },
            action: GuardAction::KillDescendants {
                signal: 15,
                cascade: false,
            },
            action_enabled: false,
            max_targets: 0,
        };

        let err = guard_step(cfg).unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
    }

    #[test]
    fn test_guard_step_action_enabled_kills_targeted_child() {
        let mut child = spawn_sleep_child();
        let child_pid = child.id();

        let mut child_visible = false;
        for _ in 0..20 {
            let desc = descendants_with_config(DescendantsConfig {
                root_pid: std::process::id(),
                max_levels: Some(1),
                filter: Some(ProcessFilter {
                    pid_in: Some(vec![child_pid]),
                    ..Default::default()
                }),
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            })
            .unwrap();
            if desc.matched_by_filter >= 1 {
                child_visible = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(child_visible, "expected spawned child to be visible");

        let cfg = GuardConfig {
            rule: GuardRule {
                root_pid: std::process::id(),
                max_levels: 1,
                filter: Some(ProcessFilter {
                    pid_in: Some(vec![child_pid]),
                    ..Default::default()
                }),
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            },
            action: GuardAction::KillDescendants {
                signal: 15,
                cascade: false,
            },
            action_enabled: true,
            max_targets: 8,
        };

        let event = guard_step_retry(&cfg, 10, 100);
        assert_eq!(event.targeted, 1);
        assert_eq!(event.killed, 1);
        assert_eq!(event.failed, 0);

        let mut exited = false;
        for _ in 0..20 {
            if let Some(_status) = child.try_wait().expect("poll child exit") {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !exited {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert!(exited, "guard_step should terminate targeted child");
    }

    #[test]
    fn test_guard_step_action_enabled_applies_max_targets_cap() {
        let mut child_a = spawn_sleep_child();
        let mut child_b = spawn_sleep_child();
        let pids = vec![child_a.id(), child_b.id()];

        // Wait until both children are discoverable as direct descendants.
        let mut both_visible = false;
        for _ in 0..20 {
            let desc = descendants_with_config(DescendantsConfig {
                root_pid: std::process::id(),
                max_levels: Some(1),
                filter: Some(ProcessFilter {
                    pid_in: Some(pids.clone()),
                    ..Default::default()
                }),
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            })
            .unwrap();
            if desc.matched_by_filter >= 2 {
                both_visible = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(both_visible, "expected both spawned children to be visible");

        let cfg = GuardConfig {
            rule: GuardRule {
                root_pid: std::process::id(),
                max_levels: 1,
                filter: Some(ProcessFilter {
                    pid_in: Some(pids.clone()),
                    ..Default::default()
                }),
                cpu_mode: CpuMode::Lifetime,
                sample_duration: None,
            },
            action: GuardAction::KillDescendants {
                signal: 15,
                cascade: false,
            },
            action_enabled: true,
            max_targets: 1,
        };

        let event = guard_step_retry(&cfg, 10, 100);

        assert_eq!(event.matched, 2);
        assert_eq!(event.targeted, 1);
        assert_eq!(event.killed, 1);
        assert_eq!(event.failed, 0);
        assert!(
            event
                .warnings
                .iter()
                .any(|w| w.contains("target count capped at max_targets=1")),
            "expected max_targets cap warning, got: {:?}",
            event.warnings
        );

        // Exactly one process should exit quickly; the other remains until cleanup.
        let mut exited_count = 0;
        for _ in 0..20 {
            exited_count = 0;
            if child_a.try_wait().expect("poll child A").is_some() {
                exited_count += 1;
            }
            if child_b.try_wait().expect("poll child B").is_some() {
                exited_count += 1;
            }
            if exited_count >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(
            exited_count >= 1,
            "expected at least one child to exit after capped guard_step kill"
        );

        for child in [&mut child_a, &mut child_b] {
            if child.try_wait().expect("final poll").is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn test_ancestors_self() {
        let pid = std::process::id();
        let result = ancestors(pid, 64, ProcessOptions::default()).unwrap();

        assert_eq!(result.schema_id, ANCESTORS_RESULT_V1);
        assert_eq!(result.pid, pid);
        assert!(
            !result.chain.is_empty(),
            "chain should include at least self"
        );
        assert_eq!(
            result.chain[0].pid, pid,
            "first element should be starting PID"
        );

        // Chain should have at least 2 elements (self + parent)
        assert!(
            result.chain.len() >= 2,
            "chain should include at least self and parent, got {}",
            result.chain.len()
        );
    }

    #[test]
    fn test_ancestors_rejects_pid_zero() {
        let err = ancestors(0, 10, ProcessOptions::default()).unwrap_err();
        assert!(matches!(err, SysprimsError::InvalidArgument { .. }));
    }

    #[test]
    fn test_ancestors_nonexistent_pid() {
        let err = ancestors(99999999, 10, ProcessOptions::default()).unwrap_err();
        assert!(matches!(err, SysprimsError::NotFound { .. }));
    }

    #[test]
    fn test_ancestors_max_depth_zero() {
        let pid = std::process::id();
        let result = ancestors(pid, 0, ProcessOptions::default()).unwrap();

        // max_depth=0 means just the starting PID
        assert_eq!(result.chain.len(), 1);
        assert_eq!(result.chain[0].pid, pid);
    }

    #[test]
    fn test_proc_query_helpers_reject_unsafe_pids() {
        let unsafe_pids = [0u32, (i32::MAX as u32) + 1, u32::MAX];
        for pid in unsafe_pids {
            assert!(
                matches!(
                    controlling_tty(pid),
                    Err(SysprimsError::InvalidArgument { .. })
                ),
                "controlling_tty must reject unsafe PID {pid}"
            );
            assert!(
                matches!(process_cwd(pid), Err(SysprimsError::InvalidArgument { .. })),
                "process_cwd must reject unsafe PID {pid}"
            );
            assert!(
                matches!(child_pids(pid), Err(SysprimsError::InvalidArgument { .. })),
                "child_pids must reject unsafe PID {pid}"
            );
        }
    }

    #[test]
    fn test_process_options_omit_cmdline_wire_compat_and_validation() {
        // Default serializes without omit_cmdline or include_controlling_tty so old
        // deny_unknown_fields readers and v1.1.0 schema validators accept it.
        let default_json = serde_json::to_string(&ProcessOptions::default()).unwrap();
        assert!(
            !default_json.contains("omit_cmdline"),
            "default ProcessOptions must omit omit_cmdline on wire: {default_json}"
        );
        assert!(
            !default_json.contains("include_controlling_tty"),
            "default ProcessOptions must omit include_controlling_tty on wire: {default_json}"
        );

        // Default snapshot must not emit controlling_tty (preserves additionalProperties: false).
        let self_default = get_process(std::process::id()).unwrap();
        assert!(self_default.controlling_tty.is_none());
        let self_default_val = serde_json::to_value(&self_default).unwrap();
        assert!(
            self_default_val.get("controlling_tty").is_none(),
            "default ProcessInfo JSON must omit controlling_tty: {self_default_val}"
        );

        // Opt-in with_controlling_tty() populates controlling_tty without reading argv.
        let self_tty = get_process_with_options(
            std::process::id(),
            ProcessOptions::default()
                .without_cmdline()
                .with_controlling_tty(),
        )
        .unwrap();
        assert!(self_tty.controlling_tty.is_some());
        assert!(self_tty.cmdline.is_empty());

        // Old wire payload without omit_cmdline deserializes cleanly to omit_cmdline == false.
        let parsed: ProcessOptions =
            serde_json::from_str(r#"{"include_env":false,"include_threads":true}"#).unwrap();
        assert!(!parsed.omit_cmdline);
        assert!(parsed.include_threads);

        // New wire payload with omit_cmdline: true deserializes cleanly.
        let parsed_omit: ProcessOptions = serde_json::from_str(r#"{"omit_cmdline":true}"#).unwrap();
        assert!(parsed_omit.omit_cmdline);

        // Reject include_env + omit_cmdline in either builder order and from JSON before any read.
        let both_a = ProcessOptions::default().with_env().without_cmdline();
        let both_b = ProcessOptions::default().without_cmdline().with_env();
        let both_json: ProcessOptions =
            serde_json::from_str(r#"{"include_env":true,"omit_cmdline":true}"#).unwrap();

        for opts in [both_a, both_b, both_json] {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            platform::reset_argv_read_count();

            assert!(matches!(
                snapshot_with_options(opts),
                Err(SysprimsError::InvalidArgument { .. })
            ));
            assert!(matches!(
                get_process_with_options(std::process::id(), opts),
                Err(SysprimsError::InvalidArgument { .. })
            ));

            #[cfg(any(target_os = "macos", target_os = "linux"))]
            assert_eq!(
                platform::argv_read_count(),
                0,
                "rejected options must never invoke argv reader"
            );
        }
    }

    #[test]
    fn test_without_cmdline_performs_zero_argv_reads() {
        let opts = ProcessOptions::default().without_cmdline();

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        platform::reset_argv_read_count();

        let self_info = get_process_with_options(std::process::id(), opts).unwrap();
        assert!(self_info.cmdline.is_empty());
        assert!(self_info.env.is_none());
        assert!(!self_info.name.is_empty());

        let snap = snapshot_with_options(opts).unwrap();
        assert!(!snap.processes.is_empty());
        assert!(snap.processes.iter().all(|p| p.cmdline.is_empty()));

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert_eq!(
            platform::argv_read_count(),
            0,
            "without_cmdline must perform zero argv reads across get_process and snapshot"
        );
    }

    #[test]
    fn test_controlling_tty_serde_and_distinct_raw_dev() {
        let a = ControllingTty::Attached {
            device: Some("ttys014".to_string()),
            raw_dev: 0x1000_000e,
        };
        let b = ControllingTty::Attached {
            device: None,
            raw_dev: 0x1000_000f,
        };
        assert_ne!(a, b);
        let json_a = serde_json::to_string(&a).unwrap();
        assert!(json_a.contains(r#""status":"attached""#));
        assert!(json_a.contains(r#""device":"ttys014""#));
        let json_b = serde_json::to_string(&b).unwrap();
        assert!(!json_b.contains("device"));
        assert!(json_b.contains("raw_dev"));

        let roundtrip: ControllingTty = serde_json::from_str(&json_a).unwrap();
        assert_eq!(roundtrip, a);
    }

    #[test]
    fn test_process_cwd_self_and_nonexistent() {
        let pid = std::process::id();
        let actual = process_cwd(pid).unwrap();
        let expected = std::env::current_dir().unwrap();
        let actual_canon = std::fs::canonicalize(&actual).unwrap_or(actual);
        let expected_canon = std::fs::canonicalize(&expected).unwrap_or(expected);
        assert_eq!(actual_canon, expected_canon);

        #[cfg(unix)]
        assert!(matches!(
            process_cwd(99_999_999),
            Err(SysprimsError::NotFound { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_process_cwd_child_literal_deleted_and_unlinked() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let base = std::env::temp_dir().join(format!(
            "sysprims-cwd-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let literal_deleted = base.join("foo (deleted)");
        let will_unlink = base.join("ephemeral");
        std::fs::create_dir_all(&literal_deleted).unwrap();
        std::fs::create_dir_all(&will_unlink).unwrap();

        // 1) A live directory literally named "foo (deleted)" must return Ok(PathBuf).
        let mut child_lit = Command::new("sleep")
            .arg("30")
            .current_dir(&literal_deleted)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let lit_cwd = process_cwd(child_lit.id()).unwrap();
        assert_eq!(
            std::fs::canonicalize(&lit_cwd).unwrap(),
            std::fs::canonicalize(&literal_deleted).unwrap()
        );
        let _ = child_lit.kill();
        let _ = child_lit.wait();

        // 2) An unlinked working directory must return Err(ResourceUnavailable), NOT NotFound.
        let mut child_unlinked = Command::new("sleep")
            .arg("30")
            .current_dir(&will_unlink)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Verify cwd is observed before unlink.
        assert!(process_cwd(child_unlinked.id()).is_ok());
        std::fs::remove_dir(&will_unlink).unwrap();

        let err = process_cwd(child_unlinked.id()).unwrap_err();
        assert!(
            matches!(
                err,
                SysprimsError::ResourceUnavailable { pid, ref resource, .. }
                    if pid == child_unlinked.id() && resource == "cwd"
            ),
            "expected ResourceUnavailable for unlinked cwd, got {err:?}"
        );
        let _ = child_unlinked.kill();
        let _ = child_unlinked.wait();

        // 3) Detached session child must report ControllingTty::Detached.
        let mut detached = unsafe {
            let mut cmd = Command::new("sleep");
            cmd.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            cmd.spawn().unwrap()
        };
        assert_eq!(
            controlling_tty(detached.id()).unwrap(),
            ControllingTty::Detached
        );
        let _ = detached.kill();
        let _ = detached.wait();

        // 4) Nonexistent PID on controlling_tty returns NotFound.
        assert!(matches!(
            controlling_tty(99_999_999),
            Err(SysprimsError::NotFound { .. })
        ));

        // 5) Real PTY child must report ControllingTty::Attached with a non-empty device name.
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let opened = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0, "openpty failed");
        let mut pty_child = unsafe {
            let mut cmd = Command::new("sleep");
            cmd.arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(move || {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    #[allow(clippy::useless_conversion)]
                    if libc::ioctl(slave_fd, libc::TIOCSCTTY.into(), 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::dup2(slave_fd, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::close(master_fd);
                    if slave_fd > 0 {
                        libc::close(slave_fd);
                    }
                    Ok(())
                });
            cmd.spawn().unwrap()
        };
        unsafe {
            libc::close(slave_fd);
        }
        // Poll briefly for child pre_exec/exec to settle its controlling terminal.
        let mut observed = ControllingTty::Detached;
        for _ in 0..50 {
            if let Ok(tty) = controlling_tty(pty_child.id()) {
                observed = tty;
                if matches!(observed, ControllingTty::Attached { .. }) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        match observed {
            ControllingTty::Attached { device, raw_dev } => {
                assert!(raw_dev != 0, "attached PTY must report non-zero raw_dev");
                assert!(
                    device.as_deref().is_some_and(|d| !d.is_empty()),
                    "attached PTY should resolve a short device name, got {device:?}"
                );
            }
            other => panic!("expected ControllingTty::Attached for PTY child, got {other:?}"),
        }
        let _ = pty_child.kill();
        let _ = pty_child.wait();
        unsafe {
            libc::close(master_fd);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_host_memory_pressure_platform_contract() {
        let result = host_memory_pressure();
        #[cfg(target_os = "macos")]
        {
            let level = result.expect("host_memory_pressure must succeed on macOS");
            assert!(matches!(
                level,
                HostMemoryPressureLevel::Normal
                    | HostMemoryPressureLevel::Warn
                    | HostMemoryPressureLevel::Critical
            ));
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(matches!(result, Err(SysprimsError::NotSupported { .. })));
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_child_pids_direct_sorted_and_missing_parent() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut c1 = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Spawn a child shell that spawns a grandchild sleep and prints the grandchild PID.
        let mut c2 = Command::new("sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(c2.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let grandchild_pid: u32 = line.trim().parse().expect("grandchild pid");

        let children = child_pids(std::process::id()).unwrap();
        assert!(children.contains(&c1.id()));
        assert!(children.contains(&c2.id()));
        assert!(
            !children.contains(&grandchild_pid),
            "child_pids(self) must exclude grandchildren"
        );
        assert!(children.windows(2).all(|w| w[0] < w[1]));

        // Direct child c2 sees its own child (grandchild_pid); leaf child c1 has no children.
        let c2_children = child_pids(c2.id()).unwrap();
        assert!(c2_children.contains(&grandchild_pid));
        let leaf = child_pids(c1.id()).unwrap();
        assert!(leaf.is_empty());

        let _ = sysprims_signal::kill(grandchild_pid, sysprims_signal::SIGKILL);
        let _ = c1.kill();
        let _ = c2.kill();
        let _ = c1.wait();
        let _ = c2.wait();

        assert!(matches!(
            child_pids(99_999_999),
            Err(SysprimsError::NotFound { .. })
        ));
    }
}
