import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import {
	RECURRENCE_REFUSAL_REASONS,
	RecurrenceQueryError,
	RecurrenceRefusal,
	RecurrenceRule,
	recurrenceContract,
	recurrenceCorpusDigest,
	tzdbVersion,
} from "../src";

const REPO_ROOT = path.resolve(__dirname, "../../../../..");
const CORPUS_DIR = path.join(
	REPO_ROOT,
	"crates",
	"sysprims-recurrence",
	"tests",
	"recurrence-v0",
	"corpus",
);
const DOCS_DIR = path.join(
	REPO_ROOT,
	"crates",
	"sysprims-recurrence",
	"tests",
	"recurrence-v0",
	"documents",
);

test("recurrence metadata exports contract, digest, tzdb version, and refusal reasons", () => {
	assert.equal(recurrenceContract(), "contract: recurrence/v0");
	assert.match(recurrenceCorpusDigest(), /^sha256:[0-9a-f]{64}$/);
	assert.ok(tzdbVersion().length > 0);
	assert.deepEqual(RECURRENCE_REFUSAL_REASONS, [
		"invalid_rule",
		"invalid_text",
		"unsupported_part",
		"invalid_tzid",
		"invalid_date",
		"dtstart_not_synchronized",
	]);
});

test("recurrence shared corpus: all positive vectors pass", () => {
	const vectorsDir = path.join(CORPUS_DIR, "vectors");
	const files = fs
		.readdirSync(vectorsDir)
		.filter((f) => f.endsWith(".json"))
		.sort();
	assert.ok(files.length > 0, "expected recurrence corpus vectors");

	for (const file of files) {
		const raw = JSON.parse(
			fs.readFileSync(path.join(vectorsDir, file), "utf8"),
		) as {
			rule?: Record<string, unknown>;
			input_text?: string[];
			canonical?: Record<string, unknown>;
			digest: string;
			text: string[];
			queries?: Array<{
				from: string;
				to: string;
				limit: number;
				expected: string[];
			}>;
			next_after?: Array<{
				after: string;
				expected: string | null;
			}>;
		};

		let rule: RecurrenceRule;
		if (raw.rule !== undefined) {
			rule = RecurrenceRule.fromJson(JSON.stringify(raw.rule));
			// Buffer input produces identical digest
			const fromBuf = RecurrenceRule.fromJson(
				Buffer.from(JSON.stringify(raw.rule), "utf8"),
			);
			assert.ok(rule.equals(fromBuf), `${file}: string vs Buffer equality`);
		} else if (raw.input_text !== undefined) {
			rule = RecurrenceRule.fromText(raw.input_text);
		} else {
			assert.fail(`${file}: vector has neither rule nor input_text`);
		}

		assert.equal(rule.digest(), raw.digest, `${file}: digest mismatch`);
		assert.deepEqual(rule.toText(), raw.text, `${file}: toText mismatch`);

		// Round-trip via canonical text
		const fromText = RecurrenceRule.fromText(rule.toText());
		assert.equal(
			fromText.digest(),
			raw.digest,
			`${file}: toText -> fromText round-trip digest`,
		);

		// Round-trip via canonical JSON bytes
		const canonicalBytes = rule.toCanonicalJson();
		assert.ok(canonicalBytes instanceof Uint8Array);
		if (raw.canonical !== undefined) {
			assert.deepEqual(
				JSON.parse(Buffer.from(canonicalBytes).toString("utf8")),
				raw.canonical,
				`${file}: canonical JSON mismatch`,
			);
		}
		const fromCanonical = RecurrenceRule.fromJson(canonicalBytes);
		assert.ok(rule.equals(fromCanonical), `${file}: canonical round-trip`);

		assert.equal(typeof rule.dtstart, "string");
		assert.equal(typeof rule.tzid, "string");
		assert.equal(typeof rule.freq, "string");

		for (const q of raw.queries ?? []) {
			const got = rule.expand(q.from, q.to, q.limit);
			assert.deepEqual(got, q.expected, `${file}: expand(${q.from}, ${q.to})`);
		}

		for (const na of raw.next_after ?? []) {
			const got = rule.nextAfter(na.after);
			assert.equal(got, na.expected, `${file}: nextAfter(${na.after})`);
		}
	}
});

test("recurrence shared corpus: all reject vectors raise RecurrenceRefusal with exact reason", () => {
	const rejectsDir = path.join(CORPUS_DIR, "rejects");
	const files = fs
		.readdirSync(rejectsDir)
		.filter((f) => f.endsWith(".json"))
		.sort();
	assert.ok(files.length > 0, "expected recurrence reject vectors");

	for (const file of files) {
		const raw = JSON.parse(
			fs.readFileSync(path.join(rejectsDir, file), "utf8"),
		) as {
			rule?: unknown;
			input_text?: string[];
			reason: string;
		};

		assert.throws(
			() => {
				if (raw.input_text !== undefined) {
					RecurrenceRule.fromText(raw.input_text);
				} else {
					RecurrenceRule.fromJson(JSON.stringify(raw.rule));
				}
			},
			(err: unknown) => {
				assert.ok(
					err instanceof RecurrenceRefusal,
					`${file}: expected RecurrenceRefusal, got ${String(err)}`,
				);
				assert.equal(err.reason, raw.reason, `${file}: reason mismatch`);
				return true;
			},
		);
	}
});

test("recurrence capability documents: fromDocumentJson validates envelope", () => {
	if (!fs.existsSync(DOCS_DIR)) return;
	const files = fs
		.readdirSync(DOCS_DIR)
		.filter((f) => f.endsWith(".json"))
		.sort();
	assert.ok(files.length > 0);
	for (const file of files) {
		const bytes = fs.readFileSync(path.join(DOCS_DIR, file));
		if (file.startsWith("reject-")) {
			assert.throws(
				() => RecurrenceRule.fromDocumentJson(bytes),
				(err: unknown) =>
					err instanceof RecurrenceRefusal && err.reason === "invalid_rule",
			);
		} else {
			const rule = RecurrenceRule.fromDocumentJson(bytes);
			assert.match(rule.digest(), /^sha256:[0-9a-f]{64}$/);
		}
	}
});

test("recurrence query errors and argument validation", () => {
	const rule = RecurrenceRule.fromJson(
		JSON.stringify({
			dtstart: "2026-01-05T09:00:00",
			tzid: "Etc/UTC",
			freq: "DAILY",
		}),
	);

	// Reversed range raises RecurrenceQueryError(reversed_range)
	assert.throws(
		() => rule.expand("2026-01-10T00:00:00Z", "2026-01-05T00:00:00Z", 10),
		(err: unknown) =>
			err instanceof RecurrenceQueryError && err.kind === "reversed_range",
	);

	// Invalid limit raises RangeError
	assert.throws(
		() => rule.expand("2026-01-05T00:00:00Z", "2026-01-10T00:00:00Z", 0),
		RangeError,
	);

	// Invalid timestamp raises RangeError
	assert.throws(() => rule.nextAfter("not-a-timestamp"), RangeError);

	// Lone UTF-16 surrogate in tzid is normalized to U+FFFD and rejected consistently on Node and Bun
	assert.throws(
		() =>
			RecurrenceRule.fromJson(
				'{"dtstart":"2026-01-05T09:00:00","tzid":"Etc/UTC\ud800","freq":"DAILY"}',
			),
		(err: unknown) =>
			err instanceof RecurrenceRefusal && err.reason === "invalid_rule",
	);
	assert.throws(
		() =>
			RecurrenceRule.fromText([
				"DTSTART;TZID=Etc/UTC\ud800:20260105T090000",
				"RRULE:FREQ=DAILY",
			]),
		(err: unknown) => err instanceof RecurrenceRefusal,
	);

	// Non-array lines raises TypeError
	assert.throws(
		() => RecurrenceRule.fromText("RRULE:FREQ=DAILY" as unknown as string[]),
		TypeError,
	);

	// Direct construction and forged fromNative are refused at runtime
	assert.equal(
		(RecurrenceRule as unknown as Record<string, unknown>).fromNative,
		undefined,
	);
	assert.throws(() => {
		// biome-ignore lint/suspicious/noExplicitAny: runtime constructor guard check
		new (RecurrenceRule as any)(
			Symbol("forged"),
			"2026-01-05T09:00:00",
			"Etc/UTC",
			"DAILY",
			new Uint8Array(),
			"sha256:forged",
			[],
		);
	}, TypeError);

	// SharedArrayBuffer-backed Uint8Array and Buffer inputs are safely copied
	const jsonBytes = Buffer.from(
		'{"dtstart":"2026-01-05T09:00:00","tzid":"Etc/UTC","freq":"DAILY"}',
		"utf8",
	);
	const sab = new SharedArrayBuffer(jsonBytes.length);
	const sharedView = new Uint8Array(sab);
	sharedView.set(jsonBytes);
	const fromSharedView = RecurrenceRule.fromJson(sharedView);
	assert.equal(fromSharedView.digest(), rule.digest());
	const sharedBuf = Buffer.from(sab);
	const fromSharedBuf = RecurrenceRule.fromJson(sharedBuf);
	assert.equal(fromSharedBuf.digest(), rule.digest());

	const validDocPath = path.join(DOCS_DIR, "first-thursday-monthly.json");
	if (fs.existsSync(validDocPath)) {
		const docBytes = fs.readFileSync(validDocPath);
		const docSab = new SharedArrayBuffer(docBytes.length);
		const docSharedView = new Uint8Array(docSab);
		docSharedView.set(docBytes);
		const docRule1 = RecurrenceRule.fromDocumentJson(docSharedView);
		const docRule2 = RecurrenceRule.fromDocumentJson(Buffer.from(docSab));
		assert.ok(docRule1.equals(docRule2));
	}
});
