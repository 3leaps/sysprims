import type {
	CatalogErrorCode,
	RecurrenceQueryErrorKind,
	RecurrenceRefusalReason,
} from "./types";

export const SysprimsErrorCode = {
	Ok: 0,
	InvalidArgument: 1,
	SpawnFailed: 2,
	Timeout: 3,
	PermissionDenied: 4,
	NotFound: 5,
	NotSupported: 6,
	GroupCreationFailed: 7,
	System: 8,
	ResourceUnavailable: 9,
	Internal: 99,
} as const;

export type SysprimsErrorCode =
	(typeof SysprimsErrorCode)[keyof typeof SysprimsErrorCode];

const errorCodeNames: Record<number, string> = Object.fromEntries(
	Object.entries(SysprimsErrorCode).map(([k, v]) => [v, k]),
);

export class SysprimsError extends Error {
	public readonly code: SysprimsErrorCode;
	public readonly codeName: string;

	constructor(code: SysprimsErrorCode, message: string) {
		super(message);
		this.name = "SysprimsError";
		this.code = code;
		this.codeName = errorCodeNames[code] ?? `Unknown(${code})`;
	}
}

/**
 * Lookup failure from the process catalog. `code` is the catalog error code
 * (for example `unknown_signal`) and the message starts with it.
 */
export class CatalogError extends Error {
	public readonly code: CatalogErrorCode;
	public readonly detail: string;

	constructor(code: CatalogErrorCode, detail: string) {
		super(`${code}: ${detail}`);
		this.name = "CatalogError";
		this.code = code;
		this.detail = detail;
	}
}

/**
 * Refusal raised when an RFC 5545 recurrence rule or JSON document is invalid
 * under `contract: recurrence/v0`.
 */
export class RecurrenceRefusal extends Error {
	public readonly reason: RecurrenceRefusalReason;
	public readonly detail: string;

	constructor(reason: RecurrenceRefusalReason, detail: string) {
		super(`${reason}: ${detail}`);
		this.name = "RecurrenceRefusal";
		this.reason = reason;
		this.detail = detail;
	}
}

/**
 * Error raised when a recurrence expansion query fails (`reversed_range` or
 * `search_limit_exceeded`).
 */
export class RecurrenceQueryError extends Error {
	public readonly kind: RecurrenceQueryErrorKind;
	public readonly detail: string;

	constructor(kind: RecurrenceQueryErrorKind, detail: string) {
		super(detail);
		this.name = "RecurrenceQueryError";
		this.kind = kind;
		this.detail = detail;
	}
}

/**
 * Typed error raised by `SignalManagerReducer` or `SignalManager`.
 */
export class SignalManagerError extends Error {
	public readonly reasonCode: string;

	constructor(reasonCode: string, message: string) {
		super(message);
		this.name = "SignalManagerError";
		this.reasonCode = reasonCode;
	}
}

/**
 * Deterministic refusal or collection error raised by evidence and live
 * observation operations. `code` is the exact normative refusal code.
 */
export class EvidenceError extends Error {
	public readonly code: string;
	public readonly detail: string;

	constructor(code: string, detail?: string) {
		const msg = detail && detail.length > 0 ? detail : code;
		super(msg);
		this.name = "EvidenceError";
		this.code = code;
		this.detail = msg;
	}
}
