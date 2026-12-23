export type JsonObject = Record<string, unknown>;

// Process types

export type ProcessState =
	| "running"
	| "sleeping"
	| "stopped"
	| "zombie"
	| "unknown";
export type CpuMode = "lifetime" | "monitor";

/**
 * Information about a single process.
 * Matches schema: process-info.schema.json#/definitions/process_info
 */
export interface ProcessInfo {
	pid: number;
	ppid: number;
	name: string;
	user?: string | null;
	cpu_percent: number;
	memory_kb: number;
	elapsed_seconds: number;
	start_time_unix_ms?: number | null;
	exe_path?: string | null;
	state: ProcessState;
	cmdline: string[];
	env?: Record<string, string> | null;
	thread_count?: number | null;
}

/**
 * Filter criteria for process listing.
 * All fields use snake_case to match FFI expectations directly.
 */
export interface ProcessFilter {
	name_contains?: string;
	name_equals?: string;
	user_equals?: string;
	pid_in?: number[];
	ppid?: number;
	state_in?: ProcessState[];
	cpu_above?: number;
	memory_above_kb?: number;
	running_for_at_least_secs?: number;
}

/**
 * Optional process detail collection controls.
 *
 * Uses camelCase at the TypeScript API boundary; converted to snake_case for FFI.
 */
export interface ProcessOptions {
	includeEnv?: boolean;
	includeThreads?: boolean;
}

/**
 * Snapshot of running processes.
 * Matches schema: process-info.schema.json
 */
export interface ProcessSnapshot {
	schema_id: string;
	timestamp: string;
	processes: ProcessInfo[];
}

// Wait PID

/**
 * Result of waiting for a PID to exit.
 * Matches schema: wait-pid-result.schema.json
 */
export interface WaitPidResult {
	schema_id: string;
	timestamp: string;
	platform: string;
	pid: number;
	exited: boolean;
	timed_out: boolean;
	exit_code?: number | null;
	warnings: string[];
}

// Terminate tree

export interface TerminateTreeConfig {
	schema_id?: string;
	grace_timeout_ms?: number | null;
	kill_timeout_ms?: number | null;
	signal?: number | null;
	kill_signal?: number | null;
}

export interface TerminateTreeResult {
	schema_id: string;
	timestamp: string;
	platform: string;
	pid: number;
	pgid?: number | null;
	signal_sent: number;
	kill_signal?: number | null;
	escalated: boolean;
	exited: boolean;
	timed_out: boolean;
	tree_kill_reliability: "guaranteed" | "best_effort";
	warnings: string[];
}

// Spawn in group

export interface SpawnInGroupConfig {
	schema_id?: string;
	argv: string[];
	cwd?: string | null;
	env?: Record<string, string> | null;
}

export interface SpawnInGroupResult {
	schema_id: string;
	timestamp: string;
	platform: string;
	pid: number;
	pgid?: number | null;
	tree_kill_reliability: "guaranteed" | "best_effort";
	warnings: string[];
}

// Session spawn

export interface RunSetsidConfig {
	schema_id?: string;
	argv: string[];
	cwd?: string | null;
	env?: Record<string, string> | null;
	wait?: boolean;
}

export interface RunNohupConfig {
	schema_id?: string;
	argv: string[];
	cwd?: string | null;
	env?: Record<string, string> | null;
	wait?: boolean;
	output_file?: string | null;
}

export type SessionSpawnVerb = "setsid" | "nohup";
export type SessionSpawnStatus = "spawned" | "completed";
export type SessionKind = "new_session" | "inherited_session";
export type SessionIdentifierProvenance =
	| "setsid_structural_child_pid"
	| "caller_context_before_spawn";

export interface SessionSpawnResult {
	schema_id: string;
	timestamp: string;
	platform: string;
	verb: SessionSpawnVerb;
	status: SessionSpawnStatus;
	pid: number | null;
	sid: number | null;
	pgid: number | null;
	session_kind: SessionKind;
	identifier_provenance: SessionIdentifierProvenance;
	exit_code: number | null;
	signal: number | null;
	output_file: string | null;
	warnings: string[];
}

// Port types

export type Protocol = "tcp" | "udp";

/**
 * Information about a listening socket binding.
 * Matches schema: port-bindings.schema.json#/definitions/port_binding
 */
export interface PortBinding {
	protocol: Protocol;
	local_addr?: string | null;
	local_port: number;
	state?: string | null;
	pid?: number | null;
	process?: ProcessInfo;
}

/**
 * Filter criteria for port listing.
 * All fields use snake_case to match FFI expectations directly.
 */
export interface PortFilter {
	protocol?: Protocol;
	local_port?: number;
}

/**
 * Snapshot of listening ports.
 * Matches schema: port-bindings.schema.json
 */
export interface PortBindingsSnapshot {
	schema_id: string;
	timestamp: string;
	platform: string;
	bindings: PortBinding[];
	warnings: string[];
}

// File descriptors

export type FdKind = "file" | "socket" | "pipe" | "unknown";

export interface FdInfo {
	fd: number;
	kind: FdKind;
	path?: string | null;
}

export interface FdFilter {
	kind?: FdKind;
}

export interface FdSnapshot {
	schema_id: string;
	timestamp: string;
	platform: string;
	pid: number;
	fds: FdInfo[];
	warnings: string[];
}

// Signal operations

export type SignalBinding = "bound" | "checked_numeric";

export interface OpenProcessHandleOptions {
	expectedStartIdentity?: string;
}

export interface BatchKillFailure {
	pid: number;
	error: string;
}

export interface BatchKillResult {
	succeeded: number[];
	failed: BatchKillFailure[];
}

// Descendants types

/**
 * A single level in a descendants traversal result.
 */
export interface DescendantsLevel {
	level: number;
	processes: ProcessInfo[];
}

/**
 * Result of a descendants traversal.
 * Matches schema: descendants-result.schema.json
 */
export interface DescendantsResult {
	schema_id: string;
	root_pid: number;
	max_levels: number;
	levels: DescendantsLevel[];
	total_found: number;
	matched_by_filter: number;
	timestamp: string;
	platform: string;
}

/**
 * Options for descendants traversal.
 */
export interface DescendantsOptions extends ProcessOptions {
	/** Maximum depth (1 = children only). Omit or use Infinity for all levels. */
	maxLevels?: number;
	/** Optional filter applied to descendant processes. */
	filter?: ProcessFilter;
	/** CPU measurement mode used for cpu_above evaluation. */
	cpuMode?: CpuMode;
	/** Sampling interval in milliseconds (used with monitor mode). */
	sampleDurationMs?: number;
}

/**
 * Options for kill-descendants operation.
 */
export interface KillDescendantsOptions {
	/** Maximum depth. Omit or use Infinity for all levels. */
	maxLevels?: number;
	/** Optional filter applied to descendant processes. */
	filter?: ProcessFilter;
	/** CPU measurement mode used for cpu_above evaluation. */
	cpuMode?: CpuMode;
	/** Sampling interval in milliseconds (used with monitor mode). */
	sampleDurationMs?: number;
	/** Expand each matched PID to include its descendant subtree. */
	cascade?: boolean;
}

/**
 * A single failure in a kill-descendants operation.
 */
export interface KillDescendantsFailure {
	pid: number;
	error: string;
}

/**
 * Result of a kill-descendants operation.
 */
export interface KillDescendantsResult {
	schema_id: string;
	signal_sent: number;
	root_pid: number;
	succeeded: number[];
	failed: KillDescendantsFailure[];
	skipped_safety: number;
}

// Ancestors types

/**
 * Result of an ancestors traversal.
 * Matches schema: ancestors-result.schema.json
 */
export interface AncestorsResult {
	schema_id: string;
	timestamp: string;
	platform: string;
	pid: number;
	chain: ProcessInfo[];
	warnings: string[];
}

/**
 * Options for ancestors traversal.
 */
export interface AncestorsOptions {
	/** Maximum depth to walk (default: 64). */
	maxDepth?: number;
	/** Optional extended process fields. */
	includeEnv?: boolean;
	includeThreads?: boolean;
}

/**
 * Rule config for one guard evaluation cycle.
 */
export interface GuardRule {
	root_pid: number;
	max_levels?: number;
	name_contains?: string;
	name_equals?: string;
	user_equals?: string;
	pid_in?: number[];
	ppid?: number;
	state_in?: ProcessState[];
	cpu_above?: number;
	memory_above_kb?: number;
	running_for_at_least_secs?: number;
	cpu_mode?: CpuMode;
	sample_duration_ms?: number;
}

/**
 * Action config for one guard cycle.
 */
export interface GuardAction {
	kind?: "kill_descendants";
	signal?: number;
	cascade?: boolean;
}

/**
 * One-shot guard step input.
 */
export interface GuardConfig {
	rule: GuardRule;
	action?: GuardAction;
	action_enabled?: boolean;
	max_targets?: number;
}

/**
 * Structured output from one guard step.
 */
export interface GuardEvent {
	schema_id: string;
	timestamp: string;
	platform: string;
	matched: number;
	targeted: number;
	killed: number;
	failed: number;
	skipped_safety: number;
	warnings: string[];
}

export interface SpawnContainedOptions {
	cwd?: string | null;
	env?: Record<string, string> | null;
	executionTimeoutMs?: number;
	graceTimeoutMs?: number;
	killTimeoutMs?: number;
	signal?: number;
	killSignal?: number;
}

export interface ContainmentIdentity {
	pid: number;
	start_time_unix_ms: number;
	exe_path: string;
}

export interface ContainmentCompletion {
	status: "empty" | "survivors" | "unknown";
	observation: string;
	observed_count?: number;
	survivor_pids?: number[];
}

export interface ContainmentSnapshot {
	schema_id: string;
	timestamp: string;
	platform: string;
	handle_state: "active" | "inert";
	leader_status: "running" | "completed" | "timed_out" | "terminated";
	identity: ContainmentIdentity;
	tree_kill_reliability: "guaranteed" | "unproven" | "best_effort";
	boundary_strength: "cooperative_group" | "kernel_enforced_job" | "unknown";
	pgid?: number | null;
	signal_sent?: number | null;
	kill_signal?: number | null;
	escalated?: boolean | null;
	exited?: boolean | null;
	timed_out?: boolean | null;
	completion?: ContainmentCompletion;
	warnings: string[];
}

// Process catalog (pinned crucible process-catalog/v0). Record keys keep the
// contract's snake_case spellings.

/**
 * Contract error codes raised by process-catalog lookups, plus the
 * binding-local argument codes `unknown_profile` and `unknown_observed_kind`.
 */
export type CatalogErrorCode =
	| "unknown_signal"
	| "unknown_signal_number"
	| "unsupported_platform_numbering"
	| "unknown_platform"
	| "unknown_exit_code"
	| "unknown_profile"
	| "unknown_observed_kind";

/** A catalog platform spelling. Windows has no POSIX signal numbers. */
export type CatalogPlatform = "linux" | "darwin" | "freebsd" | "windows";

/** Provenance of the generated catalog tables. */
export interface CatalogSource {
	repository: string;
	ref: string;
	commit: string;
	contract: string;
	contract_version: string;
	manifest_digest: string;
}

/** Native signal number per Unix platform; `null` where unsupported. */
export interface CatalogSignalNumbers {
	linux: number | null;
	darwin: number | null;
	freebsd: number | null;
}

/**
 * Per-platform support for a signal. Windows has no native level: `mapped`
 * means mapped under a named convention, never native runtime support.
 */
export interface CatalogPlatformSupport {
	linux: "native" | "unsupported";
	darwin: "native" | "unsupported";
	freebsd: "native" | "unsupported";
	windows: "mapped" | "unsupported";
}

/** `128 + N` shell presentation code per Unix platform. */
export interface CatalogShellCodes {
	linux: number;
	darwin: number;
	freebsd: number;
}

/**
 * Windows mapping for a signal under a named convention. Never native support:
 * Windows has no POSIX signals.
 */
export type CatalogWindowsMapping =
	| {
			kind: "console_event";
			convention: string;
			event: string;
			event_code: number;
	  }
	| { kind: "terminate_process"; api: string };

/** Overridable double-tap defaults. */
export interface CatalogDoubleTapDefaults {
	window_seconds: number;
	exit_code: number;
	overridable: boolean;
}

/** A full catalog signal record. */
export interface CatalogSignal {
	id: string;
	name: string;
	aliases: string[];
	description: string;
	sendable: boolean;
	catchable: boolean;
	numbers: CatalogSignalNumbers;
	platform_support: CatalogPlatformSupport;
	windows_mapping: CatalogWindowsMapping | null;
	shell_presentation_exit_codes: CatalogShellCodes;
	double_tap_defaults: CatalogDoubleTapDefaults | null;
}

/** A Fulmen exit-code profile row. */
export interface CatalogExitCode {
	code: number;
	name: string;
	category: string;
	aliases: string[];
	description: string;
	signal_id: string | null;
}

/** The target of a directional exit-code profile mapping. */
export interface CatalogMappedCode {
	code: number;
	name: string;
	quality: "exact" | "partial";
	invertible: boolean;
}

/** An application exit-code profile. */
export type CatalogExitProfile = "fulmen" | "bsd-sysexits";

/** One numeric code compared across two profiles. */
export interface CatalogProfileComparison {
	equivalent: boolean;
	left_name: string | null;
	right_name: string | null;
}

/** How a process ended, as observed. */
export type CatalogObservedKind = "exited" | "signaled";

/** What an observed termination does and does not establish (signal ids). */
export interface CatalogExitInterpretation {
	proves_signal_termination: boolean;
	candidate_shell_presentation_signal: string | null;
	terminating_signal: string | null;
}

/** The `128 + N` shell presentation convention (a lossy projection). */
export interface CatalogShellPresentation {
	offset: number;
	lossy: boolean;
	semantics: string;
	description: string;
}

/** Grouping mode for `runWithTimeout`. */
export type TimeoutGroupingMode = "group_by_default" | "foreground";

/** Options for `runWithTimeout`. */
export interface RunWithTimeoutOptions {
	timeoutMs: number;
	killAfterMs?: number;
	signal?: number;
	grouping?: TimeoutGroupingMode;
}

/** Outcome returned by `runWithTimeout`. */
export interface TimeoutResult {
	schema_id: string;
	status: "completed" | "timed_out";
	exit_code?: number;
	signal_sent?: number;
	escalated?: boolean;
	tree_kill_reliability?: "guaranteed" | "unproven" | "best_effort";
}

/** Canonical refusal reasons for `contract: recurrence/v0`. */
export type RecurrenceRefusalReason =
	| "invalid_rule"
	| "invalid_text"
	| "unsupported_part"
	| "invalid_tzid"
	| "invalid_date"
	| "dtstart_not_synchronized";

/** Query error kinds for `RecurrenceRule.expand` / `RecurrenceRule.nextAfter`. */
export type RecurrenceQueryErrorKind =
	| "reversed_range"
	| "search_limit_exceeded";

/** Normalized RFC 5545 recurrence frequency. */
export type RecurrenceFrequency =
	| "MINUTELY"
	| "HOURLY"
	| "DAILY"
	| "WEEKLY"
	| "MONTHLY"
	| "YEARLY";

/** Double-tap configuration for `SignalManager`. */
export interface SignalManagerDoubleTap {
	window_ms: number;
	exit_code: number;
}

/** Per-shutdown-signal grace periods in milliseconds for `SignalManager`. */
export interface SignalManagerGraceMs {
	int?: number | null;
	term?: number | null;
}

/** Policy input accepted by `SignalManagerReducer` and `SignalManager`. */
export interface SignalManagerPolicy {
	subscriptions?: string[];
	double_tap?: SignalManagerDoubleTap | null;
	grace_ms?: SignalManagerGraceMs;
}

/** Canonical validated policy returned by `SignalManagerReducer.policy()`. */
export interface SignalManagerResolvedPolicy {
	subscriptions: string[];
	double_tap: SignalManagerDoubleTap | null;
	grace_ms: {
		int: number | null;
		term: number | null;
	};
}

/** Signal manager reducer lifecycle phase. */
export type SignalManagerPhase = "running" | "shutting_down" | "stopped";

/** Snapshot of signal manager reducer state. */
export interface SignalManagerState {
	phase: SignalManagerPhase;
	signal?: string;
	deadline_ms?: number;
	last_int_ms?: number;
	clock_ms: number;
}

/** Input event for `SignalManagerReducer.step()`. */
export type SignalManagerEvent =
	| { type: "signal"; id: string; now_ms: number }
	| { type: "tick"; now_ms: number }
	| { type: "shutdown_complete"; now_ms: number }
	| { type: "stop"; now_ms: number };

/** Force-exit reason emitted by `SignalManagerReducer`. */
export type SignalManagerForceExitReason =
	| "double_tap"
	| "grace_expired"
	| "zero_grace";

/** Output effect emitted by `SignalManagerReducer.step()`. */
export type SignalManagerEffect =
	| { effect: "deliver"; signal: string }
	| { effect: "shutdown_requested"; signal: string }
	| { effect: "reload_requested" }
	| {
			effect: "force_exit_requested";
			code: number;
			reason: SignalManagerForceExitReason;
	  }
	| { effect: "listener_stopped" };

/** Result returned by `SignalManagerReducer.step()`. */
export interface SignalManagerStepResult {
	state: SignalManagerState;
	effects: SignalManagerEffect[];
}

/** Readiness report returned by `SignalManager.start()`. */
export interface SignalManagerReadiness {
	subscribed: string[];
	skipped: string[];
}

/** Typed lifecycle diagnostic emitted by `SignalManager`. */
export interface SignalManagerDiagnostic {
	kind: string;
	signal?: string;
	code?: number;
	reason?: string;
	error_code?: string;
}

// Host load and pressure snapshot (host-load-snapshot/v1)

export type HostMemoryPressureLevel = "normal" | "warn" | "critical";

export type HostMemoryAvailableBasis =
	| "linux_meminfo_mem_available"
	| "windows_avail_phys";

export type HostLoadWarningField =
	| "cpu.logical_cpus"
	| "cpu.load_avg"
	| "memory.total_bytes"
	| "memory.available_bytes"
	| "pressure.memory_level"
	| "pressure.memory_load_pct"
	| "pressure.psi"
	| "pressure.psi.cpu"
	| "pressure.psi.memory"
	| "pressure.psi.io"
	| "cgroup"
	| "cgroup.cpu_max"
	| "cgroup.memory_max_bytes"
	| "cgroup.memory_current_bytes";

export type HostLoadWarningReason =
	| "permission_denied"
	| "unavailable"
	| "malformed"
	| "out_of_range"
	| "scope_unresolved"
	| "unsupported_backend";

export interface HostLoadWarning {
	field: HostLoadWarningField;
	reason: HostLoadWarningReason;
}

export interface HostLoadAvg {
	one: number;
	five: number;
	fifteen: number;
}

export interface HostLoadCpu {
	logical_cpus: number | null;
	load_avg: HostLoadAvg | null;
}

export interface HostLoadMemory {
	total_bytes: string | null;
	available_bytes: string | null;
	available_basis: HostMemoryAvailableBasis | null;
}

export interface HostPsiStall {
	avg10: number;
	avg60: number;
	avg300: number;
	total_us: string;
}

export interface HostPsiCpuResource {
	some: HostPsiStall;
}

export interface HostPsiResource {
	some: HostPsiStall;
	full: HostPsiStall | null;
}

export interface HostPsi {
	cpu: HostPsiCpuResource | null;
	memory: HostPsiResource | null;
	io: HostPsiResource | null;
}

export interface HostLoadPressure {
	memory_level: HostMemoryPressureLevel | null;
	memory_load_pct: number | null;
	psi: HostPsi | null;
}

export type HostCgroupScope = "current_cgroup";

export interface HostCgroupCpuMax {
	quota_us: string;
	period_us: string;
}

export interface HostCgroupV2 {
	version: number;
	scope: HostCgroupScope;
	cpu_max: HostCgroupCpuMax | null;
	memory_max_bytes: string | null;
	memory_current_bytes: string | null;
}

/**
 * Read-only host CPU, memory, pressure, and caller cgroup v2 snapshot.
 * Matches schema: host-load-snapshot.schema.json
 */
export interface HostLoadSnapshot {
	schema_id: string;
	timestamp: string;
	platform: string;
	cpu: HostLoadCpu;
	memory: HostLoadMemory;
	pressure: HostLoadPressure;
	cgroup: HostCgroupV2 | null;
	warnings: HostLoadWarning[];
}
