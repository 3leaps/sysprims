import { ContainedProcess, spawnContained } from "./containment";
import {
	CatalogError,
	EvidenceError,
	RecurrenceQueryError,
	RecurrenceRefusal,
	SignalManagerError,
	SysprimsError,
	SysprimsErrorCode,
} from "./errors";
import {
	admitAndValidateReport,
	admitIdentityEvidenceRequest,
	admitIdentityEvidenceRequestValue,
	admitReportBytes,
	admitRequestBytes,
	buildIdentityEvidenceRequest,
	buildObservationReport,
	buildPossessionProofTranscript,
	collectHostIdentifier,
	collectProcessIdentifier,
	compareHostIdentifiers,
	compareNativeObservations,
	computePublicKeyDigest,
	computeRequestDigest,
	evidenceConstants,
	InMemoryReplayStore,
	isValidFreshValueToken,
	observeProcess,
	validateRequestShape,
} from "./evidence";
import {
	callBoolOut,
	callCatalog,
	callI32Out,
	callJsonReturn,
	callJsonReturnAsync,
	callStringOut,
	callU32Out,
	callVoid,
	loadSysprims,
} from "./ffi";
import {
	RECURRENCE_REFUSAL_REASONS,
	RecurrenceRule,
	recurrenceContract,
	recurrenceCorpusDigest,
	tzdbVersion,
} from "./recurrence";
import {
	type DiagnosticSink,
	type ExitAdapter,
	type ReloadHook,
	type ShutdownHook,
	type SignalHandler,
	SignalManager,
	SignalManagerReducer,
	signalManagerDoubleTapDefaults,
} from "./signal-manager";
import type {
	AncestorsOptions,
	AncestorsResult,
	BatchKillFailure,
	BatchKillResult,
	CatalogExitCode,
	CatalogExitInterpretation,
	CatalogExitProfile,
	CatalogMappedCode,
	CatalogObservedKind,
	CatalogPlatform,
	CatalogProfileComparison,
	CatalogShellPresentation,
	CatalogSignal,
	CatalogSource,
	CpuMode,
	DescendantsOptions,
	DescendantsResult,
	FdFilter,
	FdSnapshot,
	GuardConfig,
	GuardEvent,
	HostLoadSnapshot,
	KillDescendantsOptions,
	KillDescendantsResult,
	OpenProcessHandleOptions,
	PortBindingsSnapshot,
	PortFilter,
	ProcessFilter,
	ProcessInfo,
	ProcessOptions,
	ProcessSnapshot,
	RunNohupConfig,
	RunSetsidConfig,
	RunWithTimeoutOptions,
	SessionSpawnResult,
	SignalBinding,
	SpawnInGroupConfig,
	SpawnInGroupResult,
	TerminateTreeConfig,
	TerminateTreeResult,
	TimeoutResult,
	WaitPidResult,
} from "./types";
import {
	MAX_SAFE_PID,
	U32_MAX,
	validateDuration,
	validateMaxLevels,
	validatePgid,
	validatePid,
	requireString,
	validatePort,
	validateProcessFilter,
	validateSignal,
	validateU32,
	wellFormed,
} from "./validation";

export {
	admitAndValidateReport,
	admitIdentityEvidenceRequest,
	admitIdentityEvidenceRequestValue,
	admitReportBytes,
	admitRequestBytes,
	buildIdentityEvidenceRequest,
	buildObservationReport,
	buildPossessionProofTranscript,
	CatalogError,
	collectHostIdentifier,
	collectProcessIdentifier,
	compareHostIdentifiers,
	compareNativeObservations,
	computePublicKeyDigest,
	computeRequestDigest,
	ContainedProcess,
	EvidenceError,
	evidenceConstants,
	InMemoryReplayStore,
	isValidFreshValueToken,
	MAX_SAFE_PID,
	observeProcess,
	RECURRENCE_REFUSAL_REASONS,
	RecurrenceQueryError,
	RecurrenceRefusal,
	RecurrenceRule,
	recurrenceContract,
	recurrenceCorpusDigest,
	SignalManager,
	SignalManagerError,
	SignalManagerReducer,
	signalManagerDoubleTapDefaults,
	spawnContained,
	SysprimsError,
	SysprimsErrorCode,
	tzdbVersion,
	validatePgid,
	validatePid,
	validateRequestShape,
};
export type { ContainedProcessWaitOptions } from "./containment";
export type {
	EvidenceAdmittedRequest,
	EvidenceAdmittedWire,
	EvidenceBytesInput,
	EvidenceCapabilityProbe,
	EvidenceCollectedHost,
	EvidenceCollectedProcess,
	EvidenceConstants,
	EvidenceCryptoProfileStatus,
	EvidenceFreshValue,
	EvidenceHostCollectionOptions,
	EvidenceHostCompareVerdict,
	EvidenceIssuedFreshValue,
	EvidenceObservationOptions,
	EvidencePrincipal,
	EvidenceProcessCollectionOptions,
	EvidenceProfileRef,
	EvidenceReplayClaimFn,
	EvidenceReplayClaimOutcome,
	EvidenceReplayStoreLike,
	EvidenceReportMetadata,
	EvidenceRequestAdmissionContext,
	EvidenceRequestBuildInput,
	EvidenceRequestProof,
	EvidenceRequestSessionKey,
	EvidenceRequestTool,
	EvidenceSessionKeyBindingMode,
	EvidenceSignatureVerifier,
	EvidenceSignatureVerifyOutcome,
} from "./evidence";
export type {
	DiagnosticSink,
	ExitAdapter,
	ReloadHook,
	ShutdownHook,
	SignalHandler,
};
export type {
	AncestorsOptions,
	AncestorsResult,
	BatchKillFailure,
	BatchKillResult,
	CatalogDoubleTapDefaults,
	CatalogErrorCode,
	CatalogExitCode,
	CatalogExitInterpretation,
	CatalogExitProfile,
	CatalogMappedCode,
	CatalogObservedKind,
	CatalogPlatform,
	CatalogPlatformSupport,
	CatalogProfileComparison,
	CatalogShellCodes,
	CatalogShellPresentation,
	CatalogSignal,
	CatalogSignalNumbers,
	CatalogSource,
	CatalogWindowsMapping,
	ContainmentCompletion,
	ContainmentIdentity,
	ContainmentSnapshot,
	CpuMode,
	DescendantsLevel,
	DescendantsOptions,
	DescendantsResult,
	FdFilter,
	FdInfo,
	FdKind,
	FdSnapshot,
	GuardAction,
	GuardConfig,
	GuardEvent,
	GuardRule,
	HostCgroupCpuMax,
	HostCgroupScope,
	HostCgroupV2,
	HostLoadAvg,
	HostLoadCpu,
	HostLoadMemory,
	HostLoadPressure,
	HostLoadSnapshot,
	HostLoadWarning,
	HostLoadWarningField,
	HostLoadWarningReason,
	HostMemoryAvailableBasis,
	HostMemoryPressureLevel,
	HostPsi,
	HostPsiCpuResource,
	HostPsiResource,
	HostPsiStall,
	KillDescendantsFailure,
	KillDescendantsOptions,
	KillDescendantsResult,
	OpenProcessHandleOptions,
	PortBinding,
	PortBindingsSnapshot,
	PortFilter,
	ProcessFilter,
	ProcessInfo,
	ProcessOptions,
	ProcessSnapshot,
	ProcessState,
	Protocol,
	RecurrenceFrequency,
	RecurrenceQueryErrorKind,
	RecurrenceRefusalReason,
	RunNohupConfig,
	RunSetsidConfig,
	RunWithTimeoutOptions,
	SessionIdentifierProvenance,
	SessionKind,
	SessionSpawnResult,
	SessionSpawnStatus,
	SessionSpawnVerb,
	SignalBinding,
	SignalManagerDiagnostic,
	SignalManagerDoubleTap,
	SignalManagerEffect,
	SignalManagerEvent,
	SignalManagerForceExitReason,
	SignalManagerGraceMs,
	SignalManagerPhase,
	SignalManagerPolicy,
	SignalManagerReadiness,
	SignalManagerResolvedPolicy,
	SignalManagerState,
	SignalManagerStepResult,
	SpawnContainedOptions,
	SpawnInGroupConfig,
	SpawnInGroupResult,
	TerminateTreeConfig,
	TerminateTreeResult,
	TimeoutGroupingMode,
	TimeoutResult,
	WaitPidResult,
} from "./types";

// -----------------------------------------------------------------------------
// Process Inspection
// -----------------------------------------------------------------------------

function serializeProcessOptions(options?: ProcessOptions): string {
	if (!options) {
		return "";
	}

	const wire: { include_env?: boolean; include_threads?: boolean } = {};
	if (options.includeEnv === true) {
		wire.include_env = true;
	}
	if (options.includeThreads === true) {
		wire.include_threads = true;
	}

	if (!wire.include_env && !wire.include_threads) {
		return "";
	}

	return JSON.stringify(wire);
}

function serializeDescendantsConfig(options?: {
	filter?: ProcessFilter;
	cpuMode?: CpuMode;
	sampleDurationMs?: number;
	cascade?: boolean;
}): string {
	if (!options) {
		return "";
	}

	const wire: Record<string, unknown> = {};

	if (options.filter) {
		validateProcessFilter(options.filter);
		Object.assign(wire, options.filter);
	}

	if (options.cpuMode !== undefined) {
		if (options.cpuMode !== "lifetime" && options.cpuMode !== "monitor") {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				`invalid cpuMode: ${String(options.cpuMode)}`,
			);
		}
		wire.cpu_mode = options.cpuMode;
	}

	if (options.sampleDurationMs !== undefined) {
		wire.sample_duration_ms = validateDuration(
			options.sampleDurationMs,
			"sampleDurationMs",
		);
	}

	if (options.cascade === true) {
		wire.cascade = true;
	}

	if (Object.keys(wire).length === 0) {
		return "";
	}

	return JSON.stringify(wire);
}

/**
 * Get information about a specific process by PID.
 *
 * @param pid - Process ID to query
 * @returns Process information including name, state, CPU, memory usage
 * @throws {SysprimsError} NotFound if process does not exist
 * @throws {SysprimsError} PermissionDenied if access is denied
 */
export function procGet(pid: number, options?: ProcessOptions): ProcessInfo {
	validatePid(pid);
	const lib = loadSysprims();
	const optionsJson = serializeProcessOptions(options);
	const result = callJsonReturn(() => lib.sysprimsProcGetEx(pid, optionsJson));
	return result as ProcessInfo;
}

/**
 * Observe host CPU, physical memory, pressure, and caller Linux cgroup v2 signals.
 *
 * 64-bit byte counts and cumulative microsecond counters are encoded as
 * canonical unsigned decimal strings on the wire (`"0"`..`"18446744073709551615"`,
 * or `"max"` for unbounded cgroup v2 limits).
 */
export function hostLoad(): HostLoadSnapshot {
	const lib = loadSysprims();
	return callJsonReturn(() => lib.sysprimsProcHostLoad()) as HostLoadSnapshot;
}

/**
 * Validate and round-trip a `host-load-snapshot/v1` JSON document.
 */
export function parseHostLoadSnapshot(rawJson: string): HostLoadSnapshot {
	const checked = requireString(rawJson, "rawJson");
	const lib = loadSysprims();
	return callJsonReturn(() =>
		lib.sysprimsProcParseHostLoadSnapshot(checked),
	) as HostLoadSnapshot;
}

/**
 * List running processes with optional filtering.
 *
 * Filter fields use snake_case to match FFI/schema conventions:
 * - `name_contains`: substring match (case-insensitive)
 * - `name_equals`: exact name match
 * - `user_equals`: exact username match
 * - `pid_in`: array of PIDs to include
 * - `state_in`: array of states to include
 * - `cpu_above`: minimum CPU percentage (0-100)
 * - `memory_above_kb`: minimum memory in KB
 *
 * @param filter - Optional filter criteria (all fields are AND-ed)
 * @returns Snapshot of matching processes
 *
 * @example
 * // List all processes
 * const all = processList();
 *
 * @example
 * // Filter by name substring
 * const nginx = processList({ name_contains: "nginx" });
 *
 * @example
 * // Filter by multiple criteria
 * const heavy = processList({ cpu_above: 50, memory_above_kb: 100000 });
 */
export function processList(
	filter?: ProcessFilter,
	options?: ProcessOptions,
): ProcessSnapshot {
	validateProcessFilter(filter);
	const lib = loadSysprims();
	const filterJson = filter ? JSON.stringify(filter) : "";
	const optionsJson = serializeProcessOptions(options);
	const result = callJsonReturn(() =>
		lib.sysprimsProcListEx(filterJson, optionsJson),
	);
	return result as ProcessSnapshot;
}

/**
 * List listening network ports with optional filtering.
 *
 * Results are best-effort: some platforms may not provide full process attribution,
 * and elevated privileges may be required for complete visibility. Check the
 * `warnings` array in the result for any limitations encountered.
 *
 * Filter fields use snake_case to match FFI/schema conventions:
 * - `protocol`: "tcp" or "udp"
 * - `local_port`: specific port number
 *
 * @param filter - Optional filter criteria
 * @returns Snapshot of listening ports (may be empty if no ports are listening)
 *
 * @example
 * // List all listening ports
 * const ports = listeningPorts();
 *
 * @example
 * // Filter by protocol
 * const tcpPorts = listeningPorts({ protocol: "tcp" });
 *
 * @example
 * // Find specific port
 * const http = listeningPorts({ local_port: 8080 });
 */
export function listeningPorts(filter?: PortFilter): PortBindingsSnapshot {
	if (filter?.local_port !== undefined) validatePort(filter.local_port);
	const lib = loadSysprims();
	const filterJson = filter ? JSON.stringify(filter) : "";
	const result = callJsonReturn(() =>
		lib.sysprimsProcListeningPorts(filterJson),
	);
	return result as PortBindingsSnapshot;
}

// -----------------------------------------------------------------------------
// Descendants
// -----------------------------------------------------------------------------

/**
 * Get descendants of a process.
 *
 * Performs a BFS traversal of the process tree starting at `pid` and returns
 * processes grouped by depth level.
 *
 * @param pid - Root process ID to traverse from
 * @param options - Optional traversal configuration
 * @returns Descendants grouped by level with metadata
 * @throws {SysprimsError} NotFound if root process does not exist
 * @throws {SysprimsError} InvalidArgument if pid is 0 or filter is invalid
 *
 * @example
 * // Get all descendants
 * const result = descendants(1234);
 *
 * @example
 * // Get direct children only
 * const result = descendants(1234, { maxLevels: 1 });
 *
 * @example
 * // Filter descendants by name
 * const result = descendants(1234, { filter: { name_contains: "worker" } });
 */
export function descendants(
	pid: number,
	options?: DescendantsOptions,
): DescendantsResult {
	validatePid(pid);
	const maxLevels = validateMaxLevels(options?.maxLevels);
	const configJson = serializeDescendantsConfig(options);
	const optionsJson = serializeProcessOptions(options);
	const lib = loadSysprims();
	return callJsonReturn(() =>
		lib.sysprimsProcDescendants(pid, maxLevels, configJson, optionsJson),
	) as DescendantsResult;
}

/**
 * Kill descendants of a process.
 *
 * Traverses the process tree from `pid`, collects descendant PIDs, and sends
 * the specified signal. Safety rules are enforced: root PID, self, PID 1, and
 * parent are automatically excluded from the kill list.
 *
 * @param pid - Root process ID (will NOT be killed)
 * @param signal - Signal number to send (default: 15 = SIGTERM)
 * @param options - Optional configuration
 * @returns Result with succeeded/failed PIDs and safety skip count
 * @throws {SysprimsError} NotFound if root process does not exist
 * @throws {SysprimsError} InvalidArgument if pid is 0 or filter is invalid
 *
 * @example
 * // Kill all descendants with SIGTERM
 * const result = killDescendants(1234);
 *
 * @example
 * // Force kill descendants matching a filter
 * const result = killDescendants(1234, 9, {
 *   filter: { cpu_above: 90 },
 * });
 */
export function killDescendants(
	pid: number,
	signal = 15,
	options?: KillDescendantsOptions,
): KillDescendantsResult {
	validatePid(pid);
	validateSignal(signal);
	const maxLevels = validateMaxLevels(options?.maxLevels);
	const configJson = serializeDescendantsConfig(options);
	const lib = loadSysprims();
	return callJsonReturn(() =>
		lib.sysprimsProcKillDescendants(pid, maxLevels, signal, configJson),
	) as KillDescendantsResult;
}

/**
 * Execute one guard evaluation/remediation cycle.
 *
 * Actions are gated by `action_enabled`; when false, this is evaluate-only.
 */
export function guardStep(config: GuardConfig): GuardEvent {
	validatePid(config.rule.root_pid, "rule.root_pid");
	if (config.rule.max_levels !== undefined)
		validateU32(config.rule.max_levels, "rule.max_levels");
	validateProcessFilter(config.rule, "rule");
	if (config.rule.sample_duration_ms !== undefined) {
		validateDuration(config.rule.sample_duration_ms, "rule.sample_duration_ms");
	}
	if (config.action?.signal !== undefined)
		validateSignal(config.action.signal, "action.signal");
	if (config.max_targets !== undefined) {
		validateU32(config.max_targets, "max_targets");
		if (config.max_targets === 0) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				"max_targets must be >= 1",
			);
		}
	}
	const lib = loadSysprims();
	const configJson = JSON.stringify(config);
	return callJsonReturn(() =>
		lib.sysprimsProcGuardStep(configJson),
	) as GuardEvent;
}

// -----------------------------------------------------------------------------
// Ancestors
// -----------------------------------------------------------------------------

/**
 * Walk the ancestor chain of a process.
 *
 * Returns the parent chain from `pid` upward to init/launchd.
 * The starting PID is included as the first element of the chain.
 *
 * @param pid - Starting process ID
 * @param options - Optional traversal configuration
 * @returns Ancestor chain with metadata
 * @throws {SysprimsError} NotFound if starting process does not exist
 * @throws {SysprimsError} InvalidArgument if pid is 0
 */
export function ancestors(
	pid: number,
	options?: AncestorsOptions,
): AncestorsResult {
	validatePid(pid);
	const maxDepth = validateU32(options?.maxDepth ?? 64, "maxDepth");
	const optionsJson = serializeProcessOptions(
		options?.includeEnv || options?.includeThreads
			? {
					includeEnv: options?.includeEnv,
					includeThreads: options?.includeThreads,
				}
			: undefined,
	);
	const lib = loadSysprims();
	return callJsonReturn(() =>
		lib.sysprimsProcAncestors(pid, maxDepth, optionsJson),
	) as AncestorsResult;
}

// -----------------------------------------------------------------------------
// Wait
// -----------------------------------------------------------------------------

/**
 * Wait for a PID to exit up to the provided timeout (milliseconds).
 *
 * Best-effort behavior:
 * - Unix: polling strategy (we are not necessarily the parent)
 * - Windows: process wait APIs when available
 */
export function waitPID(pid: number, timeoutMs: number): WaitPidResult {
	validatePid(pid);
	validateDuration(timeoutMs, "timeoutMs", U32_MAX);
	const lib = loadSysprims();
	const result = callJsonReturn(() => lib.sysprimsProcWaitPid(pid, timeoutMs));
	return result as WaitPidResult;
}

// -----------------------------------------------------------------------------
// File Descriptors
// -----------------------------------------------------------------------------

/**
 * List open file descriptors for a PID.
 *
 * Best-effort behavior: fields may be missing and warnings may be present.
 */
export function listFds(pid: number, filter?: FdFilter): FdSnapshot {
	validatePid(pid);
	const lib = loadSysprims();
	const filterJson = filter ? JSON.stringify(filter) : "";
	const result = callJsonReturn(() => lib.sysprimsProcListFds(pid, filterJson));
	return result as FdSnapshot;
}

// -----------------------------------------------------------------------------
// Self Introspection
// -----------------------------------------------------------------------------

/**
 * Get the process group ID of the current process.
 *
 * @returns Process group ID (PGID)
 * @throws {SysprimsError} NotSupported on Windows (POSIX concept)
 */
export function selfPGID(): number {
	const lib = loadSysprims();
	return callU32Out(() => lib.sysprimsSelfGetpgid());
}

/**
 * Get the session ID of the current process.
 *
 * @returns Session ID (SID)
 * @throws {SysprimsError} NotSupported on Windows (POSIX concept)
 */
export function selfSID(): number {
	const lib = loadSysprims();
	return callU32Out(() => lib.sysprimsSelfGetsid());
}

// -----------------------------------------------------------------------------
// Session Spawn
// -----------------------------------------------------------------------------

const RUN_SETSID_CONFIG_SCHEMA_ID =
	"https://schemas.3leaps.dev/sysprims/session/v1.0.0/run-setsid-config.schema.json";
const RUN_NOHUP_CONFIG_SCHEMA_ID =
	"https://schemas.3leaps.dev/sysprims/session/v1.0.0/run-nohup-config.schema.json";

/**
 * Run a command in a new POSIX session.
 *
 * `argv` is an argument vector, not a shell command string. With `wait: false`,
 * the child can outlive the caller; returned `sid` and `pgid` are structurally
 * derived from the child PID.
 */
export function runSetsid(config: RunSetsidConfig): SessionSpawnResult {
	const lib = loadSysprims();
	const cfg: RunSetsidConfig = {
		schema_id: config.schema_id || RUN_SETSID_CONFIG_SCHEMA_ID,
		...config,
	};
	return callJsonReturn(() =>
		lib.sysprimsRunSetsid(JSON.stringify(cfg)),
	) as SessionSpawnResult;
}

/**
 * Run a command with SIGHUP ignored.
 *
 * The child inherits the caller session and process group. Supervise the child
 * by returned `pid`; do not process-group-signal the returned `pgid`.
 * Environment overrides are merged into the inherited environment, and an
 * explicit `output_file` is opened append/create without following a final
 * symlink. `wait: true` blocks the calling thread.
 */
export function runNohup(config: RunNohupConfig): SessionSpawnResult {
	const lib = loadSysprims();
	const cfg: RunNohupConfig = {
		schema_id: config.schema_id || RUN_NOHUP_CONFIG_SCHEMA_ID,
		...config,
	};
	return callJsonReturn(() =>
		lib.sysprimsRunNohup(JSON.stringify(cfg)),
	) as SessionSpawnResult;
}

// -----------------------------------------------------------------------------
// Signal Operations
// -----------------------------------------------------------------------------

/**
 * Send a signal to a process.
 *
 * On Unix: sends the specified POSIX signal (e.g., 15=SIGTERM, 9=SIGKILL).
 * On Windows: only signal 0 (existence check) and termination signals are
 * meaningful; other signals may return NotSupported.
 *
 * @param pid - Target process ID
 * @param signal - Signal number (Unix semantics)
 * @throws {SysprimsError} NotFound if process does not exist
 * @throws {SysprimsError} PermissionDenied if access is denied
 * @throws {SysprimsError} NotSupported if signal is not supported on this platform
 *
 * @example
 * // Check if process exists (signal 0)
 * signalSend(1234, 0);
 *
 * @example
 * // Send SIGTERM
 * signalSend(1234, 15);
 */
export function signalSend(pid: number, signal: number): void {
	validatePid(pid);
	validateSignal(signal);
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsSignalSend(pid, signal));
}

/**
 * Send a signal to a process group.
 *
 * On Unix: sends the signal to all processes in the group.
 * On Windows: NotSupported (no process group concept).
 *
 * @param pgid - Target process group ID
 * @param signal - Signal number (Unix semantics)
 * @throws {SysprimsError} NotFound if process group does not exist
 * @throws {SysprimsError} PermissionDenied if access is denied
 * @throws {SysprimsError} NotSupported on Windows
 */
export function signalSendGroup(pgid: number, signal: number): void {
	validatePid(pgid, "pgid");
	validateSignal(signal);
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsSignalSendGroup(pgid, signal));
}

/**
 * Terminate a process gracefully.
 *
 * On Unix: sends SIGTERM.
 * On Windows: calls TerminateProcess.
 *
 * @param pid - Target process ID
 * @throws {SysprimsError} NotFound if process does not exist
 * @throws {SysprimsError} PermissionDenied if access is denied
 */
export function terminate(pid: number): void {
	validatePid(pid);
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsTerminate(pid));
}

/**
 * Force kill a process immediately.
 *
 * On Unix: sends SIGKILL (cannot be caught or ignored).
 * On Windows: calls TerminateProcess.
 *
 * @param pid - Target process ID
 * @throws {SysprimsError} NotFound if process does not exist
 * @throws {SysprimsError} PermissionDenied if access is denied
 */
export function forceKill(pid: number): void {
	validatePid(pid);
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsForceKill(pid));
}

function validatePidList(pids: number[]): void {
	if (!Array.isArray(pids) || pids.length === 0) {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"pids must not be empty",
		);
	}
	for (const pid of pids) {
		validatePid(pid);
	}
}

/**
 * Send a signal to multiple processes.
 *
 * PID validation happens for the entire slice before any signals are sent.
 * Individual failures are collected and returned.
 */
export function killMany(pids: number[], signal: number): BatchKillResult {
	validatePidList(pids);
	validateSignal(signal);

	const result: BatchKillResult = { succeeded: [], failed: [] };
	for (const pid of pids) {
		try {
			signalSend(pid, signal);
			result.succeeded.push(pid);
		} catch (e) {
			const msg = e instanceof Error ? e.message : String(e);
			result.failed.push({ pid, error: msg } satisfies BatchKillFailure);
		}
	}
	return result;
}

/**
 * Terminate multiple processes gracefully.
 *
 * On Unix: sends SIGTERM.
 * On Windows: calls TerminateProcess.
 */
export function terminateMany(pids: number[]): BatchKillResult {
	validatePidList(pids);

	const result: BatchKillResult = { succeeded: [], failed: [] };
	for (const pid of pids) {
		try {
			terminate(pid);
			result.succeeded.push(pid);
		} catch (e) {
			const msg = e instanceof Error ? e.message : String(e);
			result.failed.push({ pid, error: msg } satisfies BatchKillFailure);
		}
	}
	return result;
}

/**
 * Force kill multiple processes immediately.
 *
 * On Unix: sends SIGKILL.
 * On Windows: calls TerminateProcess.
 */
export function forceKillMany(pids: number[]): BatchKillResult {
	validatePidList(pids);

	const result: BatchKillResult = { succeeded: [], failed: [] };
	for (const pid of pids) {
		try {
			forceKill(pid);
			result.succeeded.push(pid);
		} catch (e) {
			const msg = e instanceof Error ? e.message : String(e);
			result.failed.push({ pid, error: msg } satisfies BatchKillFailure);
		}
	}
	return result;
}

export const SIGHUP = 1;
export const SIGINT = 2;
export const SIGQUIT = 3;
export const SIGKILL = 9;
export const SIGPIPE = 13;
export const SIGALRM = 14;
export const SIGTERM = 15;
export const SIGUSR1: number = process.platform === "darwin" ? 30 : 10;
export const SIGUSR2: number = process.platform === "darwin" ? 31 : 12;

export function terminateGroup(pgid: number): void {
	signalSendGroup(pgid, SIGTERM);
}

export function forceKillGroup(pgid: number): void {
	signalSendGroup(pgid, SIGKILL);
}

export function resolveSignalName(signalName: string): number {
	const name = requireString(signalName, "signalName");
	const lib = loadSysprims();
	return callI32Out(() => lib.sysprimsResolveSignalName(name));
}

export function matchSignalNames(pattern: string): string[] {
	const p = requireString(pattern, "pattern");
	const lib = loadSysprims();
	return lib.sysprimsMatchSignalNames(p);
}

// -----------------------------------------------------------------------------
// Process catalog: pure lookups over the pinned crucible process-catalog/v0
// tables. No process control, I/O, or handler installation. Lookup failures
// throw `CatalogError` (message starts with the catalog error code); argument
// type and range failures throw `SysprimsError` (`InvalidArgument`).
//
// A lone UTF-16 surrogate in a string argument is replaced with U+FFFD before
// the lookup, so such input never matches a catalog name.
// -----------------------------------------------------------------------------

/** Provenance of the catalog tables. */
export function catalogSource(): CatalogSource {
	const lib = loadSysprims();
	return JSON.parse(lib.sysprimsCatalogSource()) as CatalogSource;
}

/** All catalog signal records, in contract (id) order. */
export function listCatalogSignals(): CatalogSignal[] {
	const lib = loadSysprims();
	return JSON.parse(lib.sysprimsCatalogSignals()) as CatalogSignal[];
}

/** The `128 + N` shell presentation convention. */
export function shellPresentation(): CatalogShellPresentation {
	const lib = loadSysprims();
	return JSON.parse(
		lib.sysprimsCatalogShellPresentation(),
	) as CatalogShellPresentation;
}

/**
 * Resolve a signal name, alias, or id (ASCII case-insensitive, trimmed) to its
 * full record. Throws `CatalogError` (`unknown_signal`) when nothing matches.
 * A lone UTF-16 surrogate in `query` is replaced with U+FFFD.
 */
export function resolveSignal(query: string): CatalogSignal {
	const q = requireString(query, "query");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogResolveSignal(q),
	) as CatalogSignal;
}

/**
 * Resolve a native signal number on an explicit platform. Throws `CatalogError`
 * with `unknown_platform`, `unsupported_platform_numbering` (windows), or
 * `unknown_signal_number`.
 */
export function resolveSignalNumber(
	platform: CatalogPlatform,
	number: number,
): CatalogSignal {
	const p = requireString(platform, "platform");
	validateSignal(number, "number");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogResolveSignalNumber(p, number),
	) as CatalogSignal;
}

/**
 * Fulmen exit-code row for a numeric code or an exact name or alias. Throws
 * `CatalogError` (`unknown_exit_code`) when nothing matches.
 */
export function exitCodeInfo(codeOrName: number | string): CatalogExitCode {
	const lib = loadSysprims();
	if (typeof codeOrName === "string") {
		const name = wellFormed(codeOrName);
		return callCatalog(() =>
			lib.sysprimsCatalogExitCodeByName(name),
		) as CatalogExitCode;
	}
	validateSignal(codeOrName, "codeOrName");
	return callCatalog(() =>
		lib.sysprimsCatalogExitCode(codeOrName),
	) as CatalogExitCode;
}

/** Map a BSD `sysexits` code to Fulmen; `null` when unmapped. */
export function mapBsdToFulmen(code: number): CatalogMappedCode | null {
	validateSignal(code, "code");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogMapBsdToFulmen(code),
	) as CatalogMappedCode | null;
}

/** Map a Fulmen code to BSD `sysexits`; `null` when unmapped. */
export function mapFulmenToBsd(code: number): CatalogMappedCode | null {
	validateSignal(code, "code");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogMapFulmenToBsd(code),
	) as CatalogMappedCode | null;
}

/**
 * Compare one numeric code across two profiles. A shared number is never a
 * shared meaning. Throws `CatalogError` (`unknown_profile`) for other profiles.
 */
export function compareProfileCode(
	code: number,
	leftProfile: CatalogExitProfile,
	rightProfile: CatalogExitProfile,
): CatalogProfileComparison {
	validateSignal(code, "code");
	const left = requireString(leftProfile, "leftProfile");
	const right = requireString(rightProfile, "rightProfile");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogCompareProfileCode(code, left, right),
	) as CatalogProfileComparison;
}

/**
 * The `128 + N` shell presentation code for a signal id on a Unix platform.
 * Throws `CatalogError` with `unknown_platform`,
 * `unsupported_platform_numbering` (windows), or `unknown_signal`.
 */
export function shellSignalExitCode(
	signalId: string,
	platform: CatalogPlatform,
): number {
	const id = requireString(signalId, "signalId");
	const p = requireString(platform, "platform");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogShellSignalExitCode(id, p),
	) as number;
}

/**
 * Interpret an observed termination without over-claiming. An exit code in the
 * `128 + N` range yields only a candidate signal; it never proves signal
 * termination. Throws `CatalogError` with `unknown_platform` first, then
 * `unknown_observed_kind`.
 */
export function interpretObservedExit(
	kind: CatalogObservedKind,
	value: number,
	platform: CatalogPlatform,
): CatalogExitInterpretation {
	const k = requireString(kind, "kind");
	validateSignal(value, "value");
	const p = requireString(platform, "platform");
	const lib = loadSysprims();
	return callCatalog(() =>
		lib.sysprimsCatalogInterpretObservedExit(k, value, p),
	) as CatalogExitInterpretation;
}

export function killByName(pid: number, signalName: string): void {
	validatePid(pid);
	const name = requireString(signalName, "signalName");
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsKillByName(pid, name));
}

export function killGroupByName(pgid: number, signalName: string): void {
	validatePid(pgid, "pgid");
	const name = requireString(signalName, "signalName");
	const lib = loadSysprims();
	callVoid(() => lib.sysprimsKillGroupByName(pgid, name));
}

let processHandleBackstop: FinalizationRegistry<bigint> | null = null;

function getProcessHandleBackstop(): FinalizationRegistry<bigint> {
	if (processHandleBackstop === null) {
		processHandleBackstop = new FinalizationRegistry<bigint>((token) => {
			try {
				const lib = loadSysprims();
				lib.sysprimsProcessHandleClose(token);
			} catch {
				// Leak backstop only.
			}
		});
	}
	return processHandleBackstop;
}

const PROCESS_HANDLE_INTERNAL = Symbol("ProcessHandleInternal");

interface ProcessHandleOpenWire {
	token: string;
	pid: number;
	start_identity: string;
	binding: SignalBinding;
}

/**
 * Signal and exit-watch handle bound to a verified process incarnation.
 *
 * Raw OS descriptors/handles are retained in Rust and never exposed across FFI.
 */
export class ProcessHandle {
	#token: bigint | null;
	readonly #pid: number;
	readonly #startIdentity: string;
	readonly #binding: SignalBinding;

	/** @internal */
	constructor(
		guard: symbol,
		token: bigint,
		pid: number,
		startIdentity: string,
		binding: SignalBinding,
	) {
		if (guard !== PROCESS_HANDLE_INTERNAL) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				"ProcessHandle cannot be constructed directly; use openProcessHandle",
			);
		}
		this.#token = token;
		this.#pid = pid;
		this.#startIdentity = startIdentity;
		this.#binding = binding;
		getProcessHandleBackstop().register(this, token, this);
	}

	#requireToken(): bigint {
		if (this.#token == null) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				"process handle is closed",
			);
		}
		return this.#token;
	}

	get pid(): number {
		return this.#pid;
	}

	get startIdentity(): string {
		return this.#startIdentity;
	}

	get binding(): SignalBinding {
		return this.#binding;
	}

	get closed(): boolean {
		return this.#token == null;
	}

	exited(): boolean {
		const token = this.#requireToken();
		const lib = loadSysprims();
		return callBoolOut(() => lib.sysprimsProcessHandleExited(token));
	}

	signal(sig: number): SignalBinding {
		const token = this.#requireToken();
		validateSignal(sig);
		const lib = loadSysprims();
		return callStringOut(() =>
			lib.sysprimsProcessHandleSignal(token, sig),
		) as SignalBinding;
	}

	signalByName(signalName: string): SignalBinding {
		this.#requireToken();
		const sig = resolveSignalName(signalName);
		return this.signal(sig);
	}

	terminate(): SignalBinding {
		return this.signal(SIGTERM);
	}

	forceKill(): SignalBinding {
		return this.signal(SIGKILL);
	}

	close(): void {
		const token = this.#token;
		if (token == null) {
			return;
		}
		this.#token = null;
		getProcessHandleBackstop().unregister(this);
		const lib = loadSysprims();
		callVoid(() => lib.sysprimsProcessHandleClose(token));
	}

	[Symbol.dispose](): void {
		this.close();
	}

	toJSON(): never {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"ProcessHandle is not serializable",
		);
	}
}

export function openProcessHandle(
	pid: number,
	options?: OpenProcessHandleOptions,
): ProcessHandle {
	validatePid(pid);
	const expected =
		options?.expectedStartIdentity === undefined
			? null
			: requireString(options.expectedStartIdentity, "expectedStartIdentity");
	const lib = loadSysprims();
	const wire = callJsonReturn(() =>
		lib.sysprimsProcessHandleOpen(pid, expected),
	) as ProcessHandleOpenWire;
	return new ProcessHandle(
		PROCESS_HANDLE_INTERNAL,
		BigInt(wire.token),
		wire.pid,
		wire.start_identity,
		wire.binding,
	);
}

export function openProcessHandleVerified(
	pid: number,
	expectedStartIdentity: string,
): ProcessHandle {
	if (typeof expectedStartIdentity !== "string") {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"expectedStartIdentity must be a string",
		);
	}
	return openProcessHandle(pid, { expectedStartIdentity });
}

// -----------------------------------------------------------------------------
// Terminate Tree
// -----------------------------------------------------------------------------

/**
 * Terminate a process with escalation (TERM -> wait -> KILL).
 *
 * This is intended for supervisor stop flows.
 *
 * Note: this is a PID-only API. On Unix, if `pid` is a process group leader,
 * sysprims may use group kill for better coverage.
 */
export function terminateTree(
	pid: number,
	config?: TerminateTreeConfig,
): TerminateTreeResult {
	validatePid(pid);

	if (!config) {
		const lib = loadSysprims();
		return callJsonReturn(() =>
			lib.sysprimsTerminateTree(pid, ""),
		) as TerminateTreeResult;
	}

	if (config.grace_timeout_ms != null) {
		validateDuration(config.grace_timeout_ms, "grace_timeout_ms", 86_400_000);
	}
	if (config.kill_timeout_ms != null) {
		validateDuration(config.kill_timeout_ms, "kill_timeout_ms", 86_400_000);
	}
	if (config.signal != null) {
		validateSignal(config.signal, "signal");
		if (config.signal === 0) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				"signal 0 is not a valid termination policy",
			);
		}
	}
	if (config.kill_signal != null) {
		validateSignal(config.kill_signal, "kill_signal");
		if (config.kill_signal === 0) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				"kill_signal 0 is not a valid termination policy",
			);
		}
	}

	const cfg: TerminateTreeConfig = {
		schema_id:
			config.schema_id ||
			"https://schemas.3leaps.dev/sysprims/process/v1.0.0/terminate-tree-config.schema.json",
		...config,
	};

	const lib = loadSysprims();
	return callJsonReturn(() =>
		lib.sysprimsTerminateTree(pid, JSON.stringify(cfg)),
	) as TerminateTreeResult;
}

// -----------------------------------------------------------------------------
// Spawn In Group
// -----------------------------------------------------------------------------

export function spawnInGroup(config: SpawnInGroupConfig): SpawnInGroupResult {
	const lib = loadSysprims();
	const cfg: SpawnInGroupConfig = {
		schema_id:
			config.schema_id ||
			"https://schemas.3leaps.dev/sysprims/process/v1.0.0/spawn-in-group-config.schema.json",
		...config,
	};
	return callJsonReturn(() =>
		lib.sysprimsSpawnInGroup(JSON.stringify(cfg)),
	) as SpawnInGroupResult;
}

// -----------------------------------------------------------------------------
// Timeout Execution (async worker pool)
// -----------------------------------------------------------------------------

const MAX_TIMEOUT_DURATION_MS = 86_400_000;

/**
 * Execute `command` with `args` under `options.timeoutMs`, escalating if needed.
 *
 * Runs on the native async worker pool so the JavaScript event loop is not
 * blocked while the child executes.
 */
export async function runWithTimeout(
	command: string,
	args: string[],
	options: RunWithTimeoutOptions,
): Promise<TimeoutResult> {
	const cmd = requireString(command, "command");
	if (cmd.length === 0) {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"command must be a non-empty string",
		);
	}
	if (!Array.isArray(args)) {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"args must be an array of strings",
		);
	}
	const checkedArgs: string[] = [];
	for (let i = 0; i < args.length; i++) {
		checkedArgs.push(requireString(args[i], `args[${i}]`));
	}
	if (!options || typeof options !== "object") {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			"options must be an object",
		);
	}
	const timeoutMs = validateDuration(
		options.timeoutMs,
		"timeoutMs",
		MAX_TIMEOUT_DURATION_MS,
	);
	const grouping = options.grouping ?? "group_by_default";
	if (grouping !== "group_by_default" && grouping !== "foreground") {
		throw new SysprimsError(
			SysprimsErrorCode.InvalidArgument,
			`grouping must be 'group_by_default' or 'foreground', got ${String(grouping)}`,
		);
	}

	const wire: Record<string, unknown> = {
		command: cmd,
		args: checkedArgs,
		timeout_ms: timeoutMs,
		grouping,
	};
	if (options.killAfterMs !== undefined) {
		wire.kill_after_ms = validateDuration(
			options.killAfterMs,
			"killAfterMs",
			MAX_TIMEOUT_DURATION_MS,
		);
	}
	if (options.signal !== undefined) {
		const sig = validateSignal(options.signal, "signal");
		const maxSignal = process.platform === "linux" ? 64 : 31;
		if (sig <= 0 || sig > maxSignal) {
			throw new SysprimsError(
				SysprimsErrorCode.InvalidArgument,
				`signal must be between 1 and ${maxSignal}`,
			);
		}
		wire.signal = sig;
	}

	const lib = loadSysprims();
	return (await callJsonReturnAsync(() =>
		lib.sysprimsRunWithTimeout(JSON.stringify(wire)),
	)) as TimeoutResult;
}
