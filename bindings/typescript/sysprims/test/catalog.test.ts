import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import type { CatalogMappedCode } from "../src/index";
import {
	CatalogError,
	type CatalogExitProfile,
	type CatalogObservedKind,
	type CatalogPlatform,
	catalogSource,
	compareProfileCode,
	exitCodeInfo,
	interpretObservedExit,
	listCatalogSignals,
	mapBsdToFulmen,
	mapFulmenToBsd,
	matchSignalNames,
	resolveSignal,
	resolveSignalNumber,
	SysprimsError,
	SysprimsErrorCode,
	shellPresentation,
	shellSignalExitCode,
} from "../src/index";

type Json = Record<string, unknown>;

// The vendored crucible process-catalog/v0 export. PROCESS_CATALOG_EXPORT_DIR
// overrides it for out-of-tree runs (same variable as the Go runner).
function exportDir(): string {
	const override = process.env.PROCESS_CATALOG_EXPORT_DIR;
	if (override && override.length > 0) {
		return override;
	}
	return path.resolve(
		__dirname,
		"../../../../../testdata/conformance/catalog/process-catalog-v0",
	);
}

function load(rel: string): Json {
	return JSON.parse(fs.readFileSync(path.join(exportDir(), rel), "utf8"));
}

function catalogErr(fn: () => Json): Json {
	try {
		return fn();
	} catch (err) {
		if (err instanceof CatalogError) {
			assert.ok(
				err.message.startsWith(`${err.code}: `),
				`message starts with code: ${err.message}`,
			);
			return { ok: false, error: err.code };
		}
		throw err;
	}
}

function mapped(
	m: CatalogMappedCode | null,
	codeKey: string,
	nameKey: string,
): Json {
	if (m === null) {
		return { disposition: "unmapped" };
	}
	return {
		disposition: "mapped",
		[codeKey]: m.code,
		[nameKey]: m.name,
		quality: m.quality,
		invertible: m.invertible,
	};
}

function runVector(op: string, input: Json): Json {
	switch (op) {
		case "resolve_signal_name":
			return catalogErr(() => {
				const s = resolveSignal(input.query as string);
				return {
					ok: true,
					id: s.id,
					name: s.name,
					sendable: s.sendable,
					catchable: s.catchable,
				};
			});
		case "resolve_signal_number":
			return catalogErr(() => {
				const s = resolveSignalNumber(
					input.platform as CatalogPlatform,
					input.number as number,
				);
				return { ok: true, id: s.id, name: s.name };
			});
		case "match_signal_names":
			return { ok: true, matches: matchSignalNames(input.pattern as string) };
		case "resolve_windows_mapping": {
			const s = resolveSignal(input.signal_id as string);
			assert.equal(s.id, input.signal_id);
			const windows = s.platform_support.windows;
			// WindowsSupport has no native level (only mapped or unsupported), so
			// is_native is always false by contract; the adapter still derives it.
			const out: Json = {
				windows_support: windows,
				is_native: (windows as string) === "native",
			};
			// The vector shape carries kind, convention, event, and event_code; a
			// terminate_process mapping reports null for the console-event fields.
			const m = s.windows_mapping;
			out.kind = m === null ? null : m.kind;
			const ev = m !== null && m.kind === "console_event" ? m : null;
			out.convention = ev === null ? null : ev.convention;
			out.event = ev === null ? null : ev.event;
			out.event_code = ev === null ? null : ev.event_code;
			return out;
		}
		case "resolve_exit_code":
			return catalogErr(() => {
				const e =
					"query" in input
						? exitCodeInfo(input.query as string)
						: exitCodeInfo(input.code as number);
				const out: Json = {
					ok: true,
					code: e.code,
					name: e.name,
					category: e.category,
				};
				if (e.signal_id !== null) {
					out.signal_id = e.signal_id;
				}
				return out;
			});
		case "map_bsd_to_fulmen":
			return mapped(
				mapBsdToFulmen(input.bsd_code as number),
				"fulmen_code",
				"fulmen_name",
			);
		case "map_fulmen_to_bsd":
			return mapped(
				mapFulmenToBsd(input.fulmen_code as number),
				"bsd_code",
				"bsd_name",
			);
		case "compare_profile_code":
			return {
				...compareProfileCode(
					input.code as number,
					input.left_profile as CatalogExitProfile,
					input.right_profile as CatalogExitProfile,
				),
			};
		case "project_shell_signal_exit": {
			const codes: Json = {};
			for (const p of input.platforms as CatalogPlatform[]) {
				codes[p] = shellSignalExitCode(input.signal_id as string, p);
			}
			const sp = shellPresentation();
			return { lossy: sp.lossy, semantics: sp.semantics, codes };
		}
		case "interpret_observed_exit_code": {
			const kind = input.observed_kind as CatalogObservedKind;
			const value =
				kind === "exited"
					? (input.exit_code as number)
					: (input.signal_number as number);
			const r = interpretObservedExit(
				kind,
				value,
				input.platform as CatalogPlatform,
			);
			return {
				proves_signal_termination: r.proves_signal_termination,
				candidate_shell_presentation_signal:
					r.candidate_shell_presentation_signal,
				semantics: shellPresentation().semantics,
			};
		}
		default:
			throw new Error(`unhandled vector operation ${op}`);
	}
}

test("process-catalog/v0 crucible conformance vectors", () => {
	const ops = new Set<string>();
	let count = 0;
	for (const suite of [
		"vectors/signal-resolution.vectors.json",
		"vectors/exit-code-profiles.vectors.json",
	]) {
		const doc = load(suite);
		assert.equal(doc.contract_id, "contract:process-catalog/v0");
		for (const v of doc.vectors as Json[]) {
			const op = v.operation as string;
			ops.add(op);
			assert.deepStrictEqual(
				runVector(op, v.input as Json),
				v.expected,
				`vector ${v.id} (${op})`,
			);
			count++;
		}
	}
	assert.equal(count, 36, "vector count changed; review the new vectors");

	const schema = load("vector-suite.schema.json") as {
		properties: {
			vectors: { items: { properties: { operation: { enum: string[] } } } };
		};
	};
	const declared = schema.properties.vectors.items.properties.operation.enum;
	assert.deepStrictEqual([...ops].sort(), [...declared].sort());
});

test("listCatalogSignals matches the exported signal records in order", () => {
	const data = load("signals.data.json") as { signals: Json[] };
	const records = listCatalogSignals();
	assert.deepStrictEqual(
		records.map((s) => s.id),
		data.signals.map((s) => s.id),
	);
	for (const [i, want] of data.signals.entries()) {
		const got = records[i];
		const caps = want.capabilities as Json;
		assert.equal(got.name, want.name);
		assert.deepStrictEqual(got.aliases, want.aliases);
		assert.equal(got.description, want.description);
		assert.equal(got.sendable, caps.sendable);
		assert.equal(got.catchable, caps.catchable);
		assert.deepStrictEqual(got.numbers, want.platform_numbers);
		assert.deepStrictEqual(got.platform_support, want.platform_support);
		assert.deepStrictEqual(got.windows_mapping, want.windows_mapping);
		assert.deepStrictEqual(
			got.shell_presentation_exit_codes,
			want.shell_presentation_exit_codes,
		);
		assert.deepStrictEqual(
			got.double_tap_defaults,
			want.double_tap_defaults ?? null,
		);
		assert.deepStrictEqual(resolveSignal(got.name), got);
	}
});

test("catalogSource matches the vendored PIN", () => {
	const pin = Object.fromEntries(
		fs
			.readFileSync(path.join(exportDir(), "PIN"), "utf8")
			.split("\n")
			.map((line) => line.trimEnd())
			.filter((line) => line.length > 0)
			.map((line) => {
				// Key is everything before the first space; the value keeps the rest.
				const space = line.indexOf(" ");
				assert.ok(space > 0, `malformed PIN line: ${line}`);
				return [line.slice(0, space), line.slice(space + 1)];
			}),
	);
	assert.deepStrictEqual(catalogSource(), {
		repository: pin.crucible_repository,
		ref: pin.crucible_ref,
		commit: pin.crucible_commit,
		contract: pin.contract,
		contract_version: pin.contract_version,
		manifest_digest: pin.manifest_digest,
	});
});

test("catalog lookups beyond the vectors", () => {
	const int = resolveSignal("SIGINT");
	assert.deepStrictEqual(int.double_tap_defaults, {
		window_seconds: 2,
		exit_code: 130,
		overridable: true,
	});
	assert.deepStrictEqual(
		resolveSignalNumber("darwin", 30),
		resolveSignal("usr1"),
	);
	assert.equal(exitCodeInfo("EXIT_SIGINT").name, "EXIT_SIGNAL_INT");
	assert.equal(exitCodeInfo(0).signal_id, null);
	assert.equal(shellSignalExitCode("term", "linux"), 143);

	const signaled = interpretObservedExit("signaled", 15, "linux");
	assert.deepStrictEqual(signaled, {
		proves_signal_termination: true,
		candidate_shell_presentation_signal: null,
		terminating_signal: "term",
	});
	assert.equal(
		interpretObservedExit("exited", 143, "linux").terminating_signal,
		null,
	);
	assert.deepStrictEqual(compareProfileCode(64, "fulmen", "bsd-sysexits"), {
		equivalent: true,
		left_name: "EXIT_USAGE",
		right_name: "EX_USAGE",
	});
	assert.deepStrictEqual(compareProfileCode(250, "fulmen", "fulmen"), {
		equivalent: false,
		left_name: null,
		right_name: null,
	});

	const codeOf = (fn: () => unknown): string => {
		try {
			fn();
		} catch (err) {
			assert.ok(err instanceof CatalogError, `expected CatalogError: ${err}`);
			assert.ok(err.message.startsWith(`${err.code}: `));
			return err.code;
		}
		throw new Error("expected CatalogError");
	};
	assert.equal(
		codeOf(() => resolveSignal("SIGBOGUS")),
		"unknown_signal",
	);
	assert.equal(
		codeOf(() => shellSignalExitCode("bogus", "linux")),
		"unknown_signal",
	);
	assert.equal(
		codeOf(() => shellSignalExitCode("term", "windows")),
		"unsupported_platform_numbering",
	);
	assert.equal(
		codeOf(() => shellSignalExitCode("term", "plan9" as CatalogPlatform)),
		"unknown_platform",
	);
	assert.equal(
		codeOf(() => exitCodeInfo("EXIT_BOGUS")),
		"unknown_exit_code",
	);
	assert.equal(
		codeOf(() =>
			compareProfileCode(1, "fulmen", "posix" as CatalogExitProfile),
		),
		"unknown_profile",
	);
	assert.equal(
		codeOf(() =>
			interpretObservedExit("stopped" as CatalogObservedKind, 1, "linux"),
		),
		"unknown_observed_kind",
	);
	// Platform is checked before the observed kind.
	assert.equal(
		codeOf(() =>
			interpretObservedExit(
				"stopped" as CatalogObservedKind,
				1,
				"plan9" as CatalogPlatform,
			),
		),
		"unknown_platform",
	);
	assert.equal(
		codeOf(() => resolveSignalNumber("plan9" as CatalogPlatform, 999)),
		"unknown_platform",
	);

	// Echoed input is truncated to 64 characters.
	const longMessage = (() => {
		try {
			shellSignalExitCode("term", "x".repeat(500) as CatalogPlatform);
		} catch (err) {
			assert.ok(err instanceof CatalogError);
			assert.equal(err.code, "unknown_platform");
			return err.message;
		}
		throw new Error("expected CatalogError");
	})();
	assert.ok(longMessage.includes(`"${"x".repeat(64)}"\u2026`), longMessage);
	assert.ok(!longMessage.includes("x".repeat(65)), longMessage);

	// The wrapper replaces a lone surrogate with U+FFFD on every runtime; the
	// lookup then fails, even when the rest of the string is a valid name.
	assert.equal(
		codeOf(() => resolveSignal("SIG\ud800")),
		"unknown_signal",
	);
	for (const q of ["term\ud800", "\udc00term", "TERM\ud800"]) {
		assert.equal(
			codeOf(() => resolveSignal(q)),
			"unknown_signal",
			q,
		);
	}
	assert.equal(
		codeOf(() => exitCodeInfo("EXIT_SUCCESS\ud800")),
		"unknown_exit_code",
	);
	assert.throws(
		() => shellSignalExitCode("term", "x\ud800" as CatalogPlatform),
		(err: unknown) =>
			err instanceof CatalogError &&
			err.code === "unknown_platform" &&
			err.message.includes('"x\ufffd"'),
	);

	for (const bad of [1.5, Number.NaN, 2 ** 31, -(2 ** 31) - 1]) {
		assert.throws(
			() => exitCodeInfo(bad),
			(err: unknown) =>
				err instanceof SysprimsError &&
				err.code === SysprimsErrorCode.InvalidArgument,
		);
	}
	assert.throws(
		() => resolveSignal(15 as unknown as string),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
});

test("exitCodeInfo matches every exported exit-code row by code, name and alias", () => {
	const rows = (load("exit-codes.data.json") as { exit_codes: Json[] })
		.exit_codes;
	assert.equal(rows.length, 58);
	for (const row of rows) {
		const want = {
			code: row.code,
			name: row.name,
			category: row.category,
			aliases: row.aliases,
			description: row.description,
			signal_id: row.signal_id ?? null,
		};
		assert.deepStrictEqual(exitCodeInfo(row.code as number), want);
		assert.deepStrictEqual(exitCodeInfo(row.name as string), want);
		for (const alias of row.aliases as string[]) {
			assert.deepStrictEqual(exitCodeInfo(alias), want);
		}
	}
});

test("shellPresentation matches the exported convention", () => {
	const sp = (load("exit-codes.data.json") as { shell_presentation: Json })
		.shell_presentation;
	assert.deepStrictEqual(shellPresentation(), {
		offset: sp.offset,
		lossy: sp.lossy,
		semantics: sp.semantics,
		description: sp.description,
	});
});

test("BSD mappings match every exported row in both directions", () => {
	const bsd = (load("exit-codes.data.json") as { bsd_sysexits: Json })
		.bsd_sysexits;
	const directions: Array<
		[string, string, string, (code: number) => CatalogMappedCode | null]
	> = [
		["bsd_to_fulmen", "bsd_code", "fulmen", mapBsdToFulmen],
		["fulmen_to_bsd", "fulmen_code", "bsd", mapFulmenToBsd],
	];
	for (const [table, sourceKey, target, fn] of directions) {
		const rows = bsd[table] as Json[];
		assert.ok(rows.length > 0, table);
		for (const row of rows) {
			let want: CatalogMappedCode | null = null;
			if (row.disposition !== "unmapped") {
				assert.equal(row.disposition, "mapped");
				want = {
					code: row[`${target}_code`] as number,
					name: row[`${target}_name`] as string,
					quality: row.quality as CatalogMappedCode["quality"],
					invertible: row.invertible as boolean,
				};
			}
			assert.deepStrictEqual(
				fn(row[sourceKey] as number),
				want,
				`${table} ${row[sourceKey]}`,
			);
		}
	}
});
