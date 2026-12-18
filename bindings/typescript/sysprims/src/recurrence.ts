import {
	RecurrenceQueryError,
	RecurrenceRefusal,
	SysprimsError,
	SysprimsErrorCode,
} from "./errors";
import { loadSysprims, type SysprimsRecurrenceParseResult } from "./ffi";
import type {
	RecurrenceFrequency,
	RecurrenceQueryErrorKind,
	RecurrenceRefusalReason,
} from "./types";
import { requireString, U32_MAX, wellFormed } from "./validation";

const RECURRENCE_RULE_INTERNAL = Symbol("RecurrenceRuleInternal");

export const RECURRENCE_REFUSAL_REASONS: readonly RecurrenceRefusalReason[] =
	Object.freeze([
		"invalid_rule",
		"invalid_text",
		"unsupported_part",
		"invalid_tzid",
		"invalid_date",
		"dtstart_not_synchronized",
	]);

export function recurrenceContract(): string {
	return loadSysprims().sysprimsRecurrenceContract();
}

export function recurrenceCorpusDigest(): string {
	return loadSysprims().sysprimsRecurrenceCorpusDigest();
}

/** Return the IANA tzdb version compiled into `sysprims-recurrence`. */
export function tzdbVersion(): string {
	return loadSysprims().sysprimsTzdbVersion();
}

function toInputBuffer(data: Uint8Array | string, label: string): Buffer {
	if (typeof data === "string") {
		return Buffer.from(wellFormed(data), "utf8");
	}
	if (data instanceof Uint8Array) {
		// Always copy into private, non-shared storage before crossing into Rust
		// so SharedArrayBuffer-backed views cannot be mutated concurrently while
		// native code borrows the slice as &[u8].
		return Buffer.from(Uint8Array.from(data));
	}
	throw new TypeError(`${label} must be a Uint8Array or string`);
}

function unwrapParseResult(res: SysprimsRecurrenceParseResult): RecurrenceRule {
	if (!res.ok) {
		throw new RecurrenceRefusal(
			(res.errorReason ?? "invalid_rule") as RecurrenceRefusalReason,
			res.errorDetail ?? "invalid recurrence rule",
		);
	}
	const canonical = res.canonicalJson;
	if (!canonical) {
		throw new SysprimsError(
			SysprimsErrorCode.Internal,
			"native recurrence parse succeeded without canonical bytes",
		);
	}
	return new RecurrenceRule(
		RECURRENCE_RULE_INTERNAL,
		res.dtstart ?? "",
		res.tzid ?? "",
		(res.freq ?? "DAILY") as RecurrenceFrequency,
		Uint8Array.from(canonical),
		res.digest ?? "",
		res.lines ? [...res.lines] : [],
	);
}

/**
 * Validated, normalized RFC 5545 recurrence rule (`contract: recurrence/v0`).
 */
export class RecurrenceRule {
	readonly #dtstart: string;
	readonly #tzid: string;
	readonly #freq: RecurrenceFrequency;
	readonly #canonicalJson: Uint8Array;
	readonly #digest: string;
	readonly #lines: readonly string[];

	/** @internal */
	constructor(
		guard: symbol,
		dtstart: string,
		tzid: string,
		freq: RecurrenceFrequency,
		canonicalJson: Uint8Array,
		digest: string,
		lines: readonly string[],
	) {
		if (guard !== RECURRENCE_RULE_INTERNAL) {
			throw new TypeError(
				"RecurrenceRule cannot be constructed directly; use fromJson(), fromDocumentJson(), or fromText()",
			);
		}
		this.#dtstart = dtstart;
		this.#tzid = tzid;
		this.#freq = freq;
		this.#canonicalJson = Uint8Array.from(canonicalJson);
		this.#digest = digest;
		this.#lines = Object.freeze([...lines]);
	}

	/** Decode and validate a rule from a JSON rule object (`Uint8Array` or `string`). */
	static fromJson(data: Uint8Array | string): RecurrenceRule {
		const buf = toInputBuffer(data, "data");
		const lib = loadSysprims();
		return unwrapParseResult(lib.sysprimsRecurrenceFromJson(buf));
	}

	/** Decode and validate a rule from a capability-enveloped JSON document. */
	static fromDocumentJson(data: Uint8Array | string): RecurrenceRule {
		const buf = toInputBuffer(data, "data");
		const lib = loadSysprims();
		return unwrapParseResult(lib.sysprimsRecurrenceFromDocumentJson(buf));
	}

	/** Decode and validate a rule from RFC 5545 content lines. */
	static fromText(lines: readonly string[]): RecurrenceRule {
		if (!Array.isArray(lines)) {
			throw new TypeError("lines must be an array of strings");
		}
		const normalized: string[] = [];
		for (let i = 0; i < lines.length; i++) {
			const entry = lines[i];
			if (typeof entry !== "string") {
				throw new TypeError(`lines[${i}] must be a string`);
			}
			normalized.push(wellFormed(entry));
		}
		const lib = loadSysprims();
		return unwrapParseResult(lib.sysprimsRecurrenceFromText(normalized));
	}

	/** Local civil start timestamp (`YYYY-MM-DDTHH:MM:SS`). */
	get dtstart(): string {
		return this.#dtstart;
	}

	/** IANA time-zone identifier from the compiled tzdb bundle. */
	get tzid(): string {
		return this.#tzid;
	}

	/** Normalized frequency (`MINUTELY`, `HOURLY`, `DAILY`, `WEEKLY`, `MONTHLY`, `YEARLY`). */
	get freq(): RecurrenceFrequency {
		return this.#freq;
	}

	/** Return a copy of the RFC 8785 (JCS) canonical UTF-8 bytes of the normalized rule. */
	toCanonicalJson(): Uint8Array {
		return Uint8Array.from(this.#canonicalJson);
	}

	/** Return `sha256:<hex>` of `toCanonicalJson()`. */
	digest(): string {
		return this.#digest;
	}

	/** Return canonical RFC 5545 content lines. */
	toText(): string[] {
		return [...this.#lines];
	}

	/** Expand occurrences in the half-open UTC range `[fromUtc, toUtc)` up to `limit`. */
	expand(fromUtc: string, toUtc: string, limit: number): string[] {
		const fromStr = requireString(fromUtc, "fromUtc");
		const toStr = requireString(toUtc, "toUtc");
		if (
			typeof limit !== "number" ||
			!Number.isFinite(limit) ||
			!Number.isInteger(limit) ||
			limit < 1 ||
			limit > U32_MAX
		) {
			throw new RangeError(`limit must be an integer between 1 and ${U32_MAX}`);
		}
		const lib = loadSysprims();
		const res = lib.sysprimsRecurrenceExpand(
			Buffer.from(this.#canonicalJson),
			fromStr,
			toStr,
			limit,
		);
		if (!res.ok) {
			if (res.errorKind === "invalid_argument") {
				throw new RangeError(res.errorMessage ?? "invalid expand argument");
			}
			throw new RecurrenceQueryError(
				(res.errorKind ?? "reversed_range") as RecurrenceQueryErrorKind,
				res.errorMessage ?? "recurrence expand failed",
			);
		}
		return res.occurrences ? [...res.occurrences] : [];
	}

	/** Return the earliest occurrence strictly after `afterUtc`, or `null` if exhausted. */
	nextAfter(afterUtc: string): string | null {
		const afterStr = requireString(afterUtc, "afterUtc");
		const lib = loadSysprims();
		const res = lib.sysprimsRecurrenceNextAfter(
			Buffer.from(this.#canonicalJson),
			afterStr,
		);
		if (!res.ok) {
			if (res.errorKind === "invalid_argument") {
				throw new RangeError(res.errorMessage ?? "invalid nextAfter argument");
			}
			throw new RecurrenceQueryError(
				(res.errorKind ?? "search_limit_exceeded") as RecurrenceQueryErrorKind,
				res.errorMessage ?? "recurrence nextAfter failed",
			);
		}
		return res.occurrence ?? null;
	}

	/** Structural equality based on canonical JCS digest. */
	equals(other: RecurrenceRule): boolean {
		return other instanceof RecurrenceRule && this.#digest === other.#digest;
	}
}
