import fs from "node:fs";
import path from "node:path";
import { CatalogError, SysprimsError, SysprimsErrorCode } from "./errors";

import { loadNativeBinding } from "./native";
import type { CatalogErrorCode } from "./types";

let cached: SysprimsLib | null = null;

export function loadSysprims(): SysprimsLib {
	if (cached) return cached;

	const packageRoot = findPackageRoot(__dirname);

	const api: SysprimsLib = loadNativeBinding(packageRoot);
	cached = api;
	return cached;
}

function findPackageRoot(startDir: string): string | null {
	let current = startDir;
	for (let i = 0; i < 8; i++) {
		const candidate = path.join(current, "package.json");
		if (fs.existsSync(candidate)) return current;
		const parent = path.dirname(current);
		if (parent === current) break;
		current = parent;
	}
	return null;
}

export type SysprimsCallJsonResult = {
	code: number;
	json?: string;
	message?: string;
};
export type SysprimsCallU32Result = {
	code: number;
	value?: number;
	message?: string;
};
export type SysprimsCallI32Result = {
	code: number;
	value?: number;
	message?: string;
};
export type SysprimsCallBoolResult = {
	code: number;
	value?: boolean;
	message?: string;
};
export type SysprimsCallStringResult = {
	code: number;
	value?: string;
	message?: string;
};
export type SysprimsCallVoidResult = { code: number; message?: string };
export type SysprimsCatalogResult = {
	code: number;
	error?: string;
	json?: string;
	message?: string;
};
export type SysprimsCallTokenResult = {
	code: number;
	token?: bigint;
	message?: string;
};
export type SysprimsRecurrenceParseResult = {
	ok: boolean;
	errorReason?: string;
	errorDetail?: string;
	dtstart?: string;
	tzid?: string;
	freq?: string;
	canonicalJson?: Buffer;
	digest?: string;
	lines?: string[];
};
export type SysprimsRecurrenceExpandResult = {
	ok: boolean;
	errorKind?: string;
	errorMessage?: string;
	occurrences?: string[];
};
export type SysprimsRecurrenceNextResult = {
	ok: boolean;
	errorKind?: string;
	errorMessage?: string;
	occurrence?: string | null;
};
export type SysprimsSignalManagerResult = {
	ok: boolean;
	dataJson?: string;
	errorCode?: string;
	errorMessage?: string;
};
export type RawSignalManagerReducerInstance = {
	policyJson: () => string;
	stateJson: () => string;
	step: (eventJson: string) => SysprimsSignalManagerResult;
};
export type RawSignalManagerReducerClass = {
	create: (policyJson: string) => RawSignalManagerReducerInstance;
};
export type SysprimsEvidenceResult = {
	ok: boolean;
	dataJson?: string;
	canonicalBytes?: Buffer;
	canonicalPayloadBytes?: Buffer;
	errorCode?: string;
	errorMessage?: string;
};
export type RawInMemoryReplayStoreInstance = Record<string, never>;
export type RawInMemoryReplayStoreClass = {
	new (): RawInMemoryReplayStoreInstance;
};
export type NativeEvidenceVerifierFn = (
	suiteJson: string,
	keyRepJson: string,
	publicKeyBytes: Buffer,
	transcriptBytes: Buffer,
	signatureBytes: Buffer,
) => string;
export type NativeEvidenceReplayClaimFn = (
	issuerJson: string,
	freshValue: string,
	requestId: string,
	expiresAtUnix: number,
	commitNowUnix: number,
) => string;

export type SysprimsLib = {
	sysprimsAbiVersion: () => number;

	// Process inspection
	sysprimsProcGet: (pid: number) => SysprimsCallJsonResult;
	sysprimsProcGetEx: (
		pid: number,
		optionsJson: string,
	) => SysprimsCallJsonResult;
	sysprimsProcHostLoad: () => SysprimsCallJsonResult;
	sysprimsProcParseHostLoadSnapshot: (
		rawJson: string,
	) => SysprimsCallJsonResult;
	sysprimsProcList: (filterJson: string) => SysprimsCallJsonResult;
	sysprimsProcListEx: (
		filterJson: string,
		optionsJson: string,
	) => SysprimsCallJsonResult;
	sysprimsProcListeningPorts: (filterJson: string) => SysprimsCallJsonResult;
	sysprimsProcWaitPid: (
		pid: number,
		timeoutMs: number,
	) => SysprimsCallJsonResult;
	sysprimsProcListFds: (
		pid: number,
		filterJson: string,
	) => SysprimsCallJsonResult;

	// Descendants
	sysprimsProcDescendants: (
		rootPid: number,
		maxLevels: number,
		configJson: string,
		optionsJson?: string,
	) => SysprimsCallJsonResult;
	sysprimsProcKillDescendants: (
		rootPid: number,
		maxLevels: number,
		signal: number,
		configJson: string,
	) => SysprimsCallJsonResult;
	sysprimsProcGuardStep: (configJson: string) => SysprimsCallJsonResult;
	sysprimsProcAncestors: (
		pid: number,
		maxDepth: number,
		optionsJson: string,
	) => SysprimsCallJsonResult;

	// Self introspection
	sysprimsSelfGetpgid: () => SysprimsCallU32Result;
	sysprimsSelfGetsid: () => SysprimsCallU32Result;

	// Session spawn
	sysprimsRunSetsid: (configJson: string) => SysprimsCallJsonResult;
	sysprimsRunNohup: (configJson: string) => SysprimsCallJsonResult;

	// Signals
	sysprimsSignalSend: (pid: number, signal: number) => SysprimsCallVoidResult;
	sysprimsSignalSendGroup: (
		pgid: number,
		signal: number,
	) => SysprimsCallVoidResult;
	sysprimsTerminate: (pid: number) => SysprimsCallVoidResult;
	sysprimsForceKill: (pid: number) => SysprimsCallVoidResult;
	sysprimsResolveSignalName: (signalName: string) => SysprimsCallI32Result;
	sysprimsMatchSignalNames: (pattern: string) => string[];
	sysprimsKillByName: (
		pid: number,
		signalName: string,
	) => SysprimsCallVoidResult;
	sysprimsKillGroupByName: (
		pgid: number,
		signalName: string,
	) => SysprimsCallVoidResult;
	sysprimsProcessHandleOpen: (
		pid: number,
		expectedStartIdentity?: string | null,
	) => SysprimsCallJsonResult;
	sysprimsProcessHandleExited: (token: bigint) => SysprimsCallBoolResult;
	sysprimsProcessHandleSignal: (
		token: bigint,
		signal: number,
	) => SysprimsCallStringResult;
	sysprimsProcessHandleClose: (token: bigint) => SysprimsCallVoidResult;

	// Terminate tree
	sysprimsTerminateTree: (
		pid: number,
		configJson: string,
	) => SysprimsCallJsonResult;

	// Spawn in group
	sysprimsSpawnInGroup: (configJson: string) => SysprimsCallJsonResult;

	// Timeout execution (async worker pool)
	sysprimsRunWithTimeout: (
		configJson: string,
	) => Promise<SysprimsCallJsonResult>;

	sysprimsContainmentSpawn: (
		configJson: string,
	) => Promise<SysprimsCallTokenResult>;
	sysprimsContainmentIdentity: (
		token: bigint,
	) => Promise<SysprimsCallJsonResult>;
	sysprimsContainmentPoll: (token: bigint) => Promise<SysprimsCallJsonResult>;
	sysprimsContainmentWait: (
		token: bigint,
		waitTimeoutMs: number,
	) => Promise<SysprimsCallJsonResult>;
	sysprimsContainmentTerminate: (
		token: bigint,
	) => Promise<SysprimsCallJsonResult>;
	sysprimsContainmentClose: (token: bigint) => Promise<SysprimsCallVoidResult>;

	// Process catalog
	sysprimsCatalogSource: () => string;
	sysprimsCatalogSignals: () => string;
	sysprimsCatalogShellPresentation: () => string;
	sysprimsCatalogResolveSignal: (query: string) => SysprimsCatalogResult;
	sysprimsCatalogResolveSignalNumber: (
		platform: string,
		number: number,
	) => SysprimsCatalogResult;
	sysprimsCatalogExitCode: (code: number) => SysprimsCatalogResult;
	sysprimsCatalogExitCodeByName: (name: string) => SysprimsCatalogResult;
	sysprimsCatalogMapBsdToFulmen: (code: number) => SysprimsCatalogResult;
	sysprimsCatalogMapFulmenToBsd: (code: number) => SysprimsCatalogResult;
	sysprimsCatalogCompareProfileCode: (
		code: number,
		leftProfile: string,
		rightProfile: string,
	) => SysprimsCatalogResult;
	sysprimsCatalogShellSignalExitCode: (
		signalId: string,
		platform: string,
	) => SysprimsCatalogResult;
	sysprimsCatalogInterpretObservedExit: (
		kind: string,
		value: number,
		platform: string,
	) => SysprimsCatalogResult;

	// RFC 5545 recurrence (contract: recurrence/v0)
	sysprimsRecurrenceContract: () => string;
	sysprimsRecurrenceCorpusDigest: () => string;
	sysprimsTzdbVersion: () => string;
	sysprimsRecurrenceFromJson: (data: Buffer) => SysprimsRecurrenceParseResult;
	sysprimsRecurrenceFromDocumentJson: (
		data: Buffer,
	) => SysprimsRecurrenceParseResult;
	sysprimsRecurrenceFromText: (
		lines: string[],
	) => SysprimsRecurrenceParseResult;
	sysprimsRecurrenceExpand: (
		canonicalJson: Buffer,
		fromUtc: string,
		toUtc: string,
		limit: number,
	) => SysprimsRecurrenceExpandResult;
	sysprimsRecurrenceNextAfter: (
		canonicalJson: Buffer,
		afterUtc: string,
	) => SysprimsRecurrenceNextResult;

	// Signal manager policy reducer
	sysprimsSignalManagerDoubleTapDefaults: () => SysprimsSignalManagerResult;
	sysprimsSignalManagerValidatePolicy: (
		policyJson: string,
	) => SysprimsSignalManagerResult;
	RawSignalManagerReducer: RawSignalManagerReducerClass;

	// Identity evidence, request admission, and live OS observation
	sysprimsEvidenceConstants: () => string;
	sysprimsEvidenceAdmitReportBytes: (raw: Buffer) => SysprimsEvidenceResult;
	sysprimsEvidenceAdmitAndValidateReport: (
		raw: Buffer,
		inputReportsJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceCompareHostIdentifiers: (
		leftJson: string,
		rightJson: string,
		policyJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceCompareNativeObservations: (
		baselineJson: string,
		candidateJson: string,
		policyJson: string,
		acceptedProfileJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceAdmitRequestBytes: (raw: Buffer) => SysprimsEvidenceResult;
	sysprimsEvidenceValidateRequestShape: (
		requestJson: string,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceIsValidFreshValueToken: (value: string) => boolean;
	sysprimsEvidenceComputePublicKeyDigest: (
		repProfileId: string,
		canonicalPubkeyBytes: Buffer,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceComputeRequestDigest: (
		requestJson: string,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceBuildPossessionProofTranscript: (
		requestJson: string,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceBuildIdentityEvidenceRequest: (
		inputJson: string,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceAdmitIdentityEvidenceRequest: (
		raw: Buffer,
		contextJson: string,
		suppliedPublicKey?: Buffer | null,
		suppliedSignature?: Buffer | null,
		verifier?: NativeEvidenceVerifierFn | null,
		builtinReplayStore?: RawInMemoryReplayStoreInstance | null,
		customReplayClaim?: NativeEvidenceReplayClaimFn | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceAdmitIdentityEvidenceRequestValue: (
		requestJson: string,
		contextJson: string,
		suppliedPublicKey?: Buffer | null,
		suppliedSignature?: Buffer | null,
		verifier?: NativeEvidenceVerifierFn | null,
		builtinReplayStore?: RawInMemoryReplayStoreInstance | null,
		customReplayClaim?: NativeEvidenceReplayClaimFn | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceCollectHostIdentifier: (
		optionsJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceCollectProcessIdentifier: (
		pid: number,
		optionsJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceObserveProcess: (
		pid: number,
		hostScopeJson: string,
		optionsJson?: string | null,
	) => SysprimsEvidenceResult;
	sysprimsEvidenceBuildObservationReport: (
		observationJson: string,
		metadataJson?: string | null,
	) => SysprimsEvidenceResult;
	RawInMemoryReplayStore: RawInMemoryReplayStoreClass;
};

function raiseSysprimsError(code: number, message?: string): never {
	const codeNameSuffix = ` (code=${code})`;
	throw new SysprimsError(
		code as SysprimsErrorCode,
		message && message.length > 0 ? message : `sysprims error${codeNameSuffix}`,
	);
}

export function callJsonReturn(fn: () => SysprimsCallJsonResult): unknown {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return JSON.parse(r.json as string);
}

export function callCatalog(fn: () => SysprimsCatalogResult): unknown {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	if (r.error !== undefined && r.error !== null) {
		throw new CatalogError(
			r.error as CatalogErrorCode,
			r.message && r.message.length > 0 ? r.message : r.error,
		);
	}
	return JSON.parse(r.json as string);
}

export function callU32Out(fn: () => SysprimsCallU32Result): number {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return (r.value as number) >>> 0;
}

export function callI32Out(fn: () => SysprimsCallI32Result): number {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return r.value as number;
}

export function callBoolOut(fn: () => SysprimsCallBoolResult): boolean {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return Boolean(r.value);
}

export function callStringOut(fn: () => SysprimsCallStringResult): string {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return r.value as string;
}

export function callVoid(fn: () => SysprimsCallVoidResult): void {
	const r = fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
}

export async function callJsonReturnAsync(
	fn: () => Promise<SysprimsCallJsonResult>,
): Promise<unknown> {
	const r = await fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	return JSON.parse(r.json as string);
}

export async function callVoidAsync(
	fn: () => Promise<SysprimsCallVoidResult>,
): Promise<void> {
	const r = await fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
}

export async function callTokenReturnAsync(
	fn: () => Promise<SysprimsCallTokenResult>,
): Promise<bigint> {
	const r = await fn();
	if (r.code !== SysprimsErrorCode.Ok) {
		raiseSysprimsError(r.code, r.message);
	}
	if (typeof r.token !== "bigint") {
		raiseSysprimsError(
			SysprimsErrorCode.Internal,
			"containment token missing from native result",
		);
	}
	return r.token;
}
