import { EvidenceError } from "./errors";
import {
	loadSysprims,
	type NativeEvidenceReplayClaimFn,
	type NativeEvidenceVerifierFn,
	type RawInMemoryReplayStoreInstance,
	type SysprimsEvidenceResult,
} from "./ffi";
import { requireString, validatePid } from "./validation";

export type EvidenceBytesInput = Uint8Array | string;

export interface EvidenceConstants {
	readonly IDENTITY_EVIDENCE_CONTRACT: string;
	readonly IDENTITY_EVIDENCE_REQUEST_CONTRACT: string;
	readonly IDENTITY_EVIDENCE_REQUEST_PROFILE_ID: string;
	readonly IDENTITY_EVIDENCE_REQUEST_SCHEMA_REVISION: string;
	readonly IDENTITY_EVIDENCE_REQUEST_SPEC_REVISION: string;
	readonly IDENTITY_EVIDENCE_REQUEST_README_REVISION: string;
	readonly REQUEST_TRANSCRIPT_DOMAIN: string;
	readonly PUBLIC_KEY_DIGEST_DOMAIN: string;
	readonly EVIDENCE_CORPUS_DIGEST: string;
	readonly MAX_REPORT_BYTES: number;
	readonly MAX_CANONICAL_BYTES: number;
	readonly MAX_JSON_DEPTH: number;
	readonly MAX_REQUEST_BYTES: number;
	readonly MAX_REQUEST_JSON_DEPTH: number;
	readonly MAX_FRESH_VALUE_SECONDS: number;
	readonly MAX_FUTURE_SKEW_SECONDS: number;
}

export interface EvidenceProfileRef {
	id: string;
	revision: string;
}

export interface EvidencePrincipal {
	namespace: string;
	value: string;
}

export interface EvidenceFreshValue {
	value: string;
	issuer: EvidencePrincipal;
	issued_at: string;
	expires_at: string;
}

export interface EvidenceIssuedFreshValue {
	fresh_value: EvidenceFreshValue;
	audience: EvidencePrincipal;
}

export interface EvidenceAdmittedWire {
	readonly canonicalBytes: Uint8Array;
	readonly digest: string;
	readonly value: unknown;
}

export type EvidenceSessionKeyBindingMode =
	| "present"
	| "deferred"
	| "not-possible";

export type EvidenceCryptoProfileStatus = "not-selected" | "selected";

export type EvidenceSignatureVerifyOutcome =
	| "valid"
	| "invalid"
	| "unavailable";

export type EvidenceReplayClaimOutcome =
	| "claimed"
	| "fresh_value_expired"
	| "fresh_value_replayed"
	| "request_id_replayed"
	| "unavailable";

export type EvidenceSignatureVerifier = (
	suite: EvidenceProfileRef,
	keyRepresentation: EvidenceProfileRef,
	publicKeyBytes: Uint8Array,
	transcriptBytes: Uint8Array,
	signatureBytes: Uint8Array,
) => EvidenceSignatureVerifyOutcome;

export type EvidenceReplayClaimFn = (
	issuer: EvidencePrincipal,
	freshValue: string,
	requestId: string,
	expiresAtUnix: number,
	commitNowUnix: number,
) => EvidenceReplayClaimOutcome;

export interface EvidenceReplayStoreLike {
	atomicClaim?: EvidenceReplayClaimFn;
	claim?: EvidenceReplayClaimFn;
}

export interface EvidenceRequestTool {
	name: string;
	version: string;
}

export interface EvidenceRequestSessionKey {
	key_ref: string;
	representation_profile: EvidenceProfileRef;
	public_key_digest: string;
}

export interface EvidenceRequestProof {
	suite: EvidenceProfileRef;
	transcript_digest: string;
	signature_digest: string;
}

export interface EvidenceRequestBuildInput {
	request_id: string;
	created_at: string;
	audience: EvidencePrincipal;
	fresh_value: EvidenceFreshValue;
	report: Record<string, unknown>;
	tool: EvidenceRequestTool;
	session_key_mode: EvidenceSessionKeyBindingMode;
	session_key?: EvidenceRequestSessionKey;
	proof?: EvidenceRequestProof;
}

export interface EvidenceRequestAdmissionContext {
	expected_audience: EvidencePrincipal;
	expected_issuer: EvidencePrincipal;
	issued_fresh_values?: EvidenceIssuedFreshValue[];
	now_utc: string;
	commit_now_utc?: string;
	/**
	 * Map of `"<profile_id>@<sha256:revision>"` keys (split on the final `@`, so
	 * legal profile IDs containing `@` are preserved) to expected evidence method.
	 */
	profile_methods?: Record<string, string>;
	input_reports?: Record<string, unknown>;
	crypto_profile_status?: EvidenceCryptoProfileStatus;
	accepted_suites?: EvidenceProfileRef[];
	accepted_key_representations?: EvidenceProfileRef[];
	verifier?: EvidenceSignatureVerifier | null;
	supplied_public_key?: Uint8Array | null;
	supplied_signature?: Uint8Array | null;
	replay_store?:
		| InMemoryReplayStore
		| EvidenceReplayStoreLike
		| EvidenceReplayClaimFn
		| null;
	max_fresh_value_seconds?: number;
	max_future_skew_seconds?: number;
}

export interface EvidenceAdmittedRequest {
	readonly canonicalBytes: Uint8Array;
	readonly envelopeDigest: string;
	readonly requestDigest: string;
	readonly requestId: string;
	readonly reportId: string;
	readonly reportDigest: string;
	readonly sessionKeyMode: EvidenceSessionKeyBindingMode;
	readonly value: Record<string, unknown>;
}

export interface EvidenceHostCompareVerdict {
	readonly outcome: string;
	readonly code: string;
	readonly qualified: string;
}

export interface EvidenceHostCollectionOptions {
	namespace?: string;
	host_subject_kind?: string;
	probe_dmi_product_uuid?: boolean;
	observed_at?: string;
	report_id?: string;
	producer_revision?: string;
	root_dir?: string;
}

export interface EvidenceCollectedHost {
	readonly canonicalReportBytes: Uint8Array;
	readonly canonicalPayloadBytes: Uint8Array;
	readonly report: Record<string, unknown>;
	readonly payload: Record<string, unknown>;
	readonly reportDigest: string;
	readonly payloadDigest: string;
	readonly composite: Record<string, unknown> | null;
	readonly compositeUuidV8: string | null;
}

export interface EvidenceProcessCollectionOptions {
	namespace?: string;
	host_namespace?: string;
	observed_at?: string;
	report_id?: string;
	producer_revision?: string;
}

export interface EvidenceCollectedProcess {
	readonly canonicalReportBytes: Uint8Array;
	readonly canonicalPayloadBytes: Uint8Array;
	readonly identifier: Record<string, unknown>;
	readonly hostScope: Record<string, unknown>;
	readonly report: Record<string, unknown>;
	readonly payload: Record<string, unknown>;
	readonly reportDigest: string;
	readonly payloadDigest: string;
	readonly uuidV8: string;
}

export interface EvidenceObservationOptions {
	subject_ref?: string;
	observed_at?: string;
	probe_security_principal?: boolean;
	include_namespace_context_digest?: boolean;
	include_executable_digest?: boolean;
	include_arguments_digest?: boolean;
	include_security_context_digest?: boolean;
}

export interface EvidenceCapabilityProbe {
	provider: string;
	status: string;
	reason: string;
}

export interface EvidenceReportMetadata {
	report_id?: string;
	created_at?: string;
	producer_name?: string;
	producer_revision?: string;
	host_subject_id?: string;
	evidence_id?: string;
	source?: string;
	collector?: string;
	exit_handle_capability?: EvidenceCapabilityProbe;
}

const REPLAY_STORE_INNER = Symbol("InMemoryReplayStoreInner");

/**
 * Thread-safe Rust-backed atomic dual-key replay store for
 * `identity-evidence-request/v0`.
 */
export class InMemoryReplayStore {
	readonly [REPLAY_STORE_INNER]: RawInMemoryReplayStoreInstance;

	constructor() {
		const lib = loadSysprims();
		this[REPLAY_STORE_INNER] = new lib.RawInMemoryReplayStore();
	}
}

function hasLoneSurrogate(value: string): boolean {
	for (let i = 0; i < value.length; i++) {
		const cu = value.charCodeAt(i);
		if (cu >= 0xd800 && cu <= 0xdbff) {
			if (i + 1 >= value.length) return true;
			const next = value.charCodeAt(i + 1);
			if (next < 0xdc00 || next > 0xdfff) return true;
			i++;
		} else if (cu >= 0xdc00 && cu <= 0xdfff) {
			return true;
		}
	}
	return false;
}

function toInputBuffer(
	data: EvidenceBytesInput,
	label: string,
	errCode: string,
): Buffer {
	if (typeof data === "string") {
		if (hasLoneSurrogate(data)) {
			throw new EvidenceError(
				errCode,
				`${label} contains an unpaired UTF-16 surrogate`,
			);
		}
		return Buffer.from(data, "utf8");
	}
	if (data instanceof Uint8Array) {
		// Copy into private non-shared storage before crossing into Rust.
		return Buffer.from(Uint8Array.from(data));
	}
	throw new TypeError(`${label} must be a Uint8Array or string`);
}

function toOptionalBuffer(
	data: Uint8Array | null | undefined,
	label: string,
): Buffer | null {
	if (data === undefined || data === null) return null;
	if (data instanceof Uint8Array) {
		return Buffer.from(Uint8Array.from(data));
	}
	throw new TypeError(`${label} must be a Uint8Array or null`);
}

function toObjectJsonString(
	value: unknown,
	label: string,
	errCode = "request-wire-invalid",
): string {
	if (value === null || typeof value !== "object" || Array.isArray(value)) {
		throw new TypeError(`${label} must be a non-null plain object`);
	}
	try {
		const out = JSON.stringify(value);
		if (typeof out !== "string") {
			throw new EvidenceError(errCode, `${label} is not JSON-serializable`);
		}
		if (hasLoneSurrogate(out)) {
			throw new EvidenceError(
				errCode,
				`${label} contains an unpaired UTF-16 surrogate`,
			);
		}
		return out;
	} catch (err) {
		if (err instanceof EvidenceError) throw err;
		throw new EvidenceError(errCode, `${label} is not valid JSON`);
	}
}

function unwrapResult(res: SysprimsEvidenceResult): {
	data: unknown;
	canonicalBytes?: Uint8Array;
	canonicalPayloadBytes?: Uint8Array;
} {
	if (!res.ok) {
		throw new EvidenceError(
			res.errorCode ?? "internal",
			res.errorMessage ?? res.errorCode ?? "evidence error",
		);
	}
	const data =
		res.dataJson !== undefined ? (JSON.parse(res.dataJson) as unknown) : null;
	return {
		data,
		canonicalBytes: res.canonicalBytes
			? Uint8Array.from(res.canonicalBytes)
			: undefined,
		canonicalPayloadBytes: res.canonicalPayloadBytes
			? Uint8Array.from(res.canonicalPayloadBytes)
			: undefined,
	};
}

function unwrapWire(res: SysprimsEvidenceResult): EvidenceAdmittedWire {
	const unwrapped = unwrapResult(res);
	const body = unwrapped.data as { digest: string; value: unknown };
	if (!unwrapped.canonicalBytes) {
		throw new EvidenceError("internal", "missing canonical bytes");
	}
	return {
		canonicalBytes: unwrapped.canonicalBytes,
		digest: body.digest,
		value: body.value,
	};
}

function unwrapAdmittedRequest(
	res: SysprimsEvidenceResult,
): EvidenceAdmittedRequest {
	const unwrapped = unwrapResult(res);
	const body = unwrapped.data as {
		envelope_digest: string;
		request_digest: string;
		request_id: string;
		report_id: string;
		report_digest: string;
		session_key_mode: EvidenceSessionKeyBindingMode;
		value: Record<string, unknown>;
	};
	if (!unwrapped.canonicalBytes) {
		throw new EvidenceError("internal", "missing canonical bytes");
	}
	return {
		canonicalBytes: unwrapped.canonicalBytes,
		envelopeDigest: body.envelope_digest,
		requestDigest: body.request_digest,
		requestId: body.request_id,
		reportId: body.report_id,
		reportDigest: body.report_digest,
		sessionKeyMode: body.session_key_mode,
		value: body.value,
	};
}

function prepareAdmissionContext(context: EvidenceRequestAdmissionContext): {
	contextJson: string;
	suppliedPublicKey: Buffer | null;
	suppliedSignature: Buffer | null;
	verifier: NativeEvidenceVerifierFn | null;
	builtinReplayStore: RawInMemoryReplayStoreInstance | null;
	customReplayClaim: NativeEvidenceReplayClaimFn | null;
} {
	if (!context || typeof context !== "object") {
		throw new TypeError("context must be an object");
	}
	const suppliedPublicKey = toOptionalBuffer(
		context.supplied_public_key,
		"supplied_public_key",
	);
	const suppliedSignature = toOptionalBuffer(
		context.supplied_signature,
		"supplied_signature",
	);

	let nativeVerifier: NativeEvidenceVerifierFn | null = null;
	if (context.verifier !== undefined && context.verifier !== null) {
		if (typeof context.verifier !== "function") {
			throw new TypeError("context.verifier must be a function or null");
		}
		const userVerifier = context.verifier;
		nativeVerifier = (suiteJson, keyRepJson, pkBuf, trBuf, sigBuf) => {
			try {
				const suite = JSON.parse(suiteJson) as EvidenceProfileRef;
				const keyRep = JSON.parse(keyRepJson) as EvidenceProfileRef;
				const outcome = userVerifier(
					suite,
					keyRep,
					Uint8Array.from(pkBuf),
					Uint8Array.from(trBuf),
					Uint8Array.from(sigBuf),
				);
				return typeof outcome === "string" ? outcome : "unavailable";
			} catch {
				return "unavailable";
			}
		};
	}

	let builtinReplayStore: RawInMemoryReplayStoreInstance | null = null;
	let customReplayClaim: NativeEvidenceReplayClaimFn | null = null;
	const store = context.replay_store;
	if (store !== undefined && store !== null) {
		if (store instanceof InMemoryReplayStore) {
			builtinReplayStore = store[REPLAY_STORE_INNER];
		} else if (typeof store === "function") {
			const claimFn = store;
			customReplayClaim = (issuerJson, fv, reqId, expUnix, nowUnix) => {
				try {
					const issuer = JSON.parse(issuerJson) as EvidencePrincipal;
					const out = claimFn(issuer, fv, reqId, expUnix, nowUnix);
					return typeof out === "string" ? out : "unavailable";
				} catch {
					return "unavailable";
				}
			};
		} else if (typeof store === "object") {
			const method =
				typeof store.atomicClaim === "function"
					? store.atomicClaim
					: typeof store.claim === "function"
						? store.claim
						: null;
			if (!method) {
				throw new TypeError(
					"context.replay_store must be InMemoryReplayStore, an object with atomicClaim/claim, a function, or null",
				);
			}
			const claimFn = method.bind(store) as EvidenceReplayClaimFn;
			customReplayClaim = (issuerJson, fv, reqId, expUnix, nowUnix) => {
				try {
					const issuer = JSON.parse(issuerJson) as EvidencePrincipal;
					const out = claimFn(issuer, fv, reqId, expUnix, nowUnix);
					return typeof out === "string" ? out : "unavailable";
				} catch {
					return "unavailable";
				}
			};
		} else {
			throw new TypeError(
				"context.replay_store must be InMemoryReplayStore, an object with atomicClaim/claim, a function, or null",
			);
		}
	}

	const wireCtx: Record<string, unknown> = {
		expected_audience: context.expected_audience,
		expected_issuer: context.expected_issuer,
		issued_fresh_values: context.issued_fresh_values ?? [],
		now_utc: context.now_utc,
	};
	if (context.commit_now_utc !== undefined) {
		wireCtx.commit_now_utc = context.commit_now_utc;
	}
	if (context.profile_methods !== undefined) {
		wireCtx.profile_methods = context.profile_methods;
	}
	if (context.input_reports !== undefined) {
		wireCtx.input_reports = context.input_reports;
	}
	if (context.crypto_profile_status !== undefined) {
		wireCtx.crypto_profile_status = context.crypto_profile_status;
	}
	if (context.accepted_suites !== undefined) {
		wireCtx.accepted_suites = context.accepted_suites;
	}
	if (context.accepted_key_representations !== undefined) {
		wireCtx.accepted_key_representations = context.accepted_key_representations;
	}
	if (context.max_fresh_value_seconds !== undefined) {
		wireCtx.max_fresh_value_seconds = context.max_fresh_value_seconds;
	}
	if (context.max_future_skew_seconds !== undefined) {
		wireCtx.max_future_skew_seconds = context.max_future_skew_seconds;
	}

	return {
		contextJson: toObjectJsonString(wireCtx, "context"),
		suppliedPublicKey,
		suppliedSignature,
		verifier: nativeVerifier,
		builtinReplayStore,
		customReplayClaim,
	};
}

let cachedConstants: EvidenceConstants | null = null;

/** Return pinned `identity-evidence/v0` and `identity-evidence-request/v0` constants. */
export function evidenceConstants(): EvidenceConstants {
	if (!cachedConstants) {
		const lib = loadSysprims();
		cachedConstants = Object.freeze(
			JSON.parse(lib.sysprimsEvidenceConstants()) as EvidenceConstants,
		);
	}
	return cachedConstants;
}

// ============================================================================
// Portable Evidence & Report Admission
// ============================================================================

export function admitReportBytes(
	raw: EvidenceBytesInput,
): EvidenceAdmittedWire {
	const buf = toInputBuffer(raw, "raw", "lone_surrogate");
	const lib = loadSysprims();
	return unwrapWire(lib.sysprimsEvidenceAdmitReportBytes(buf));
}

export function admitAndValidateReport(
	raw: EvidenceBytesInput,
	inputReports?: Record<string, unknown>,
): EvidenceAdmittedWire {
	const buf = toInputBuffer(raw, "raw", "lone_surrogate");
	const inputsJson =
		inputReports !== undefined
			? toObjectJsonString(inputReports, "inputReports", "invalid_json")
			: null;
	const lib = loadSysprims();
	return unwrapWire(
		lib.sysprimsEvidenceAdmitAndValidateReport(buf, inputsJson),
	);
}

export function compareHostIdentifiers(
	left: Record<string, unknown>,
	right: Record<string, unknown>,
	policy?: Record<string, unknown>,
): EvidenceHostCompareVerdict {
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceCompareHostIdentifiers(
			toObjectJsonString(left, "left", "invalid-payload"),
			toObjectJsonString(right, "right", "invalid-payload"),
			policy !== undefined
				? toObjectJsonString(policy, "policy", "invalid-evaluation-policy")
				: null,
		),
	);
	return res.data as EvidenceHostCompareVerdict;
}

export function compareNativeObservations(
	baseline: Record<string, unknown>,
	candidate: Record<string, unknown>,
	policy: Record<string, unknown>,
	acceptedProfile?: EvidenceProfileRef,
): string {
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceCompareNativeObservations(
			toObjectJsonString(baseline, "baseline", "invalid-observation"),
			toObjectJsonString(candidate, "candidate", "invalid-observation"),
			toObjectJsonString(policy, "policy", "invalid-evaluation-policy"),
			acceptedProfile !== undefined
				? toObjectJsonString(
						acceptedProfile,
						"acceptedProfile",
						"invalid-evaluation-policy",
					)
				: null,
		),
	);
	return res.data as string;
}

// ============================================================================
// identity-evidence-request/v0
// ============================================================================

export function admitRequestBytes(
	raw: EvidenceBytesInput,
): EvidenceAdmittedWire {
	const buf = toInputBuffer(raw, "raw", "request-wire-invalid");
	const lib = loadSysprims();
	return unwrapWire(lib.sysprimsEvidenceAdmitRequestBytes(buf));
}

export function validateRequestShape(request: Record<string, unknown>): void {
	const lib = loadSysprims();
	unwrapResult(
		lib.sysprimsEvidenceValidateRequestShape(
			toObjectJsonString(request, "request"),
		),
	);
}

export function isValidFreshValueToken(value: string): boolean {
	const str = requireString(value, "value");
	const lib = loadSysprims();
	return lib.sysprimsEvidenceIsValidFreshValueToken(str);
}

export function computePublicKeyDigest(
	repProfileId: string,
	canonicalPubkeyBytes: Uint8Array,
): string {
	const id = requireString(repProfileId, "repProfileId");
	if (!(canonicalPubkeyBytes instanceof Uint8Array)) {
		throw new TypeError("canonicalPubkeyBytes must be a Uint8Array");
	}
	const buf = Buffer.from(Uint8Array.from(canonicalPubkeyBytes));
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceComputePublicKeyDigest(id, buf),
	);
	return res.data as string;
}

export function computeRequestDigest(request: Record<string, unknown>): string {
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceComputeRequestDigest(
			toObjectJsonString(request, "request"),
		),
	);
	return res.data as string;
}

export function buildPossessionProofTranscript(
	request: Record<string, unknown>,
): EvidenceAdmittedWire {
	const lib = loadSysprims();
	return unwrapWire(
		lib.sysprimsEvidenceBuildPossessionProofTranscript(
			toObjectJsonString(request, "request"),
		),
	);
}

export function buildIdentityEvidenceRequest(
	input: EvidenceRequestBuildInput,
): EvidenceAdmittedWire {
	const lib = loadSysprims();
	return unwrapWire(
		lib.sysprimsEvidenceBuildIdentityEvidenceRequest(
			toObjectJsonString(input, "input"),
		),
	);
}

export function admitIdentityEvidenceRequest(
	raw: EvidenceBytesInput,
	context: EvidenceRequestAdmissionContext,
): EvidenceAdmittedRequest {
	const buf = toInputBuffer(raw, "raw", "request-wire-invalid");
	const prep = prepareAdmissionContext(context);
	const lib = loadSysprims();
	return unwrapAdmittedRequest(
		lib.sysprimsEvidenceAdmitIdentityEvidenceRequest(
			buf,
			prep.contextJson,
			prep.suppliedPublicKey,
			prep.suppliedSignature,
			prep.verifier,
			prep.builtinReplayStore,
			prep.customReplayClaim,
		),
	);
}

export function admitIdentityEvidenceRequestValue(
	request: Record<string, unknown>,
	context: EvidenceRequestAdmissionContext,
): EvidenceAdmittedRequest {
	const reqJson = toObjectJsonString(request, "request");
	const prep = prepareAdmissionContext(context);
	const lib = loadSysprims();
	return unwrapAdmittedRequest(
		lib.sysprimsEvidenceAdmitIdentityEvidenceRequestValue(
			reqJson,
			prep.contextJson,
			prep.suppliedPublicKey,
			prep.suppliedSignature,
			prep.verifier,
			prep.builtinReplayStore,
			prep.customReplayClaim,
		),
	);
}

// ============================================================================
// Live OS Observation & Identifiers
// ============================================================================

export function collectHostIdentifier(
	options?: EvidenceHostCollectionOptions,
): EvidenceCollectedHost {
	const optsJson =
		options !== undefined
			? toObjectJsonString(options, "options", "invalid-options")
			: null;
	const lib = loadSysprims();
	const res = unwrapResult(lib.sysprimsEvidenceCollectHostIdentifier(optsJson));
	const body = res.data as {
		report: Record<string, unknown>;
		payload: Record<string, unknown>;
		report_digest: string;
		payload_digest: string;
		composite: Record<string, unknown> | null;
		composite_uuid_v8: string | null;
	};
	if (!res.canonicalBytes || !res.canonicalPayloadBytes) {
		throw new EvidenceError("internal", "missing canonical host bytes");
	}
	return {
		canonicalReportBytes: res.canonicalBytes,
		canonicalPayloadBytes: res.canonicalPayloadBytes,
		report: body.report,
		payload: body.payload,
		reportDigest: body.report_digest,
		payloadDigest: body.payload_digest,
		composite: body.composite,
		compositeUuidV8: body.composite_uuid_v8,
	};
}

export function collectProcessIdentifier(
	pid: number,
	options?: EvidenceProcessCollectionOptions,
): EvidenceCollectedProcess {
	validatePid(pid);
	const optsJson =
		options !== undefined
			? toObjectJsonString(options, "options", "invalid-options")
			: null;
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceCollectProcessIdentifier(pid, optsJson),
	);
	const body = res.data as {
		identifier: Record<string, unknown>;
		host_scope: Record<string, unknown>;
		report: Record<string, unknown>;
		payload: Record<string, unknown>;
		report_digest: string;
		payload_digest: string;
		uuid_v8: string;
	};
	if (!res.canonicalBytes || !res.canonicalPayloadBytes) {
		throw new EvidenceError("internal", "missing canonical process bytes");
	}
	return {
		canonicalReportBytes: res.canonicalBytes,
		canonicalPayloadBytes: res.canonicalPayloadBytes,
		identifier: body.identifier,
		hostScope: body.host_scope,
		report: body.report,
		payload: body.payload,
		reportDigest: body.report_digest,
		payloadDigest: body.payload_digest,
		uuidV8: body.uuid_v8,
	};
}

export function observeProcess(
	pid: number,
	hostScope: Record<string, unknown>,
	options?: EvidenceObservationOptions,
): Record<string, unknown> {
	validatePid(pid);
	const lib = loadSysprims();
	const res = unwrapResult(
		lib.sysprimsEvidenceObserveProcess(
			pid,
			toObjectJsonString(hostScope, "hostScope", "invalid-host-scope"),
			options !== undefined
				? toObjectJsonString(options, "options", "invalid-options")
				: null,
		),
	);
	return res.data as Record<string, unknown>;
}

export function buildObservationReport(
	observation: Record<string, unknown>,
	metadata?: EvidenceReportMetadata,
): EvidenceAdmittedWire {
	const lib = loadSysprims();
	return unwrapWire(
		lib.sysprimsEvidenceBuildObservationReport(
			toObjectJsonString(observation, "observation", "invalid-observation"),
			metadata !== undefined
				? toObjectJsonString(metadata, "metadata", "invalid-metadata")
				: null,
		),
	);
}
