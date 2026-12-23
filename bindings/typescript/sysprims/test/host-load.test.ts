import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

import {
	type HostLoadSnapshot,
	SysprimsError,
	SysprimsErrorCode,
	hostLoad,
	parseHostLoadSnapshot,
} from "../src/index";

const HOST_LOAD_SCHEMA_ID =
	"https://schemas.3leaps.dev/sysprims/process/v1.0.0/host-load-snapshot.schema.json";

function hostLoadVectorsPath(): string {
	const override = process.env.HOST_LOAD_CONFORMANCE_VECTORS;
	if (override && override.length > 0) {
		return override;
	}
	const procOverride = process.env.PROC_CONFORMANCE_VECTORS;
	if (procOverride && procOverride.length > 0) {
		return path.join(path.dirname(procOverride), "host-load-v1.json");
	}
	return path.resolve(
		__dirname,
		"../../../../../testdata/conformance/proc/host-load-v1.json",
	);
}

test("live hostLoad snapshot and parseHostLoadSnapshot round-trip", () => {
	const snap: HostLoadSnapshot = hostLoad();
	assert.equal(snap.schema_id, HOST_LOAD_SCHEMA_ID);
	assert.ok(["linux", "macos", "windows"].includes(snap.platform));
	assert.equal(typeof snap.timestamp, "string");
	assert.ok(Array.isArray(snap.warnings));

	assert.notEqual(snap.cpu.logical_cpus, null);
	assert.ok((snap.cpu.logical_cpus ?? 0) >= 1);

	assert.equal(typeof snap.memory.total_bytes, "string");
	assert.ok(BigInt(snap.memory.total_bytes ?? "0") > 0n);

	if (snap.platform === "macos") {
		assert.equal(snap.memory.available_bytes, null);
		assert.equal(snap.memory.available_basis, null);
		assert.equal(snap.cgroup, null);
	} else if (snap.platform === "windows") {
		assert.equal(snap.cpu.load_avg, null);
		assert.equal(snap.cgroup, null);
	}

	const roundtripped = parseHostLoadSnapshot(JSON.stringify(snap));
	assert.deepEqual(roundtripped, snap);
});

test("host-load-v1 conformance corpus round-trips and rejects malformed wire docs", () => {
	const raw = fs.readFileSync(hostLoadVectorsPath(), "utf8");
	const corpus = JSON.parse(raw) as {
		schema_id: string;
		collector_vectors: Array<{
			id: string;
			expected_snapshot?: HostLoadSnapshot | null;
		}>;
		wire_rejection_vectors: Array<{
			id: string;
			payload: unknown;
		}>;
		raw_wire_rejection_vectors?: Array<{
			id: string;
			raw_json: string;
		}>;
	};
	assert.equal(corpus.schema_id, HOST_LOAD_SCHEMA_ID);

	for (const entry of corpus.collector_vectors) {
		if (!entry.expected_snapshot) continue;
		const parsed = parseHostLoadSnapshot(
			JSON.stringify(entry.expected_snapshot),
		);
		assert.deepEqual(parsed, entry.expected_snapshot, entry.id);
	}

	for (const entry of corpus.wire_rejection_vectors) {
		assert.throws(
			() => parseHostLoadSnapshot(JSON.stringify(entry.payload)),
			(err: unknown) =>
				err instanceof SysprimsError &&
				err.code === SysprimsErrorCode.InvalidArgument,
			entry.id,
		);
	}

	for (const entry of corpus.raw_wire_rejection_vectors ?? []) {
		assert.throws(
			() => parseHostLoadSnapshot(entry.raw_json),
			(err: unknown) =>
				err instanceof SysprimsError &&
				err.code === SysprimsErrorCode.InvalidArgument,
			entry.id,
		);
	}
});

test("parseHostLoadSnapshot rejects non-string input", () => {
	assert.throws(
		// @ts-expect-error testing runtime input validation
		() => parseHostLoadSnapshot(123),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
});
