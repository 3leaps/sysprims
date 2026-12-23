import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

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
	EvidenceError,
	type EvidencePrincipal,
	type EvidenceProfileRef,
	type EvidenceReplayClaimOutcome,
	type EvidenceRequestAdmissionContext,
	type EvidenceSignatureVerifyOutcome,
	evidenceConstants,
	InMemoryReplayStore,
	isValidFreshValueToken,
	observeProcess,
	validateRequestShape,
} from "../src/index";

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..", "..");
const EVIDENCE_CORPUS_DIR = path.join(
	REPO_ROOT,
	"crates",
	"sysprims-evidence",
	"tests",
	"identity-evidence-v0",
);
const PARITY_CASES_PATH = path.join(
	REPO_ROOT,
	"crates",
	"sysprims-evidence",
	"tests",
	"parity-cases.json",
);
const REQUEST_CORPUS_DIR = path.join(
	REPO_ROOT,
	"crates",
	"sysprims-evidence",
	"tests",
	"identity-evidence-request-v0",
);

function decodeHexOpt(value: unknown): Uint8Array | null {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length % 2 !== 0
	) {
		return null;
	}
	if (!/^[0-9a-fA-F]+$/.test(value)) {
		return null;
	}
	return Uint8Array.from(Buffer.from(value, "hex"));
}

test("evidence constants and fresh_value token validation", () => {
	const c = evidenceConstants();
	assert.equal(c.IDENTITY_EVIDENCE_CONTRACT, "identity-evidence/v0");
	assert.equal(
		c.IDENTITY_EVIDENCE_REQUEST_CONTRACT,
		"identity-evidence-request/v0",
	);
	assert.equal(
		c.IDENTITY_EVIDENCE_REQUEST_PROFILE_ID,
		"urn:3leaps:identity-evidence-request:v0",
	);
	assert.equal(c.MAX_REPORT_BYTES, 262_144);
	assert.equal(c.MAX_REQUEST_BYTES, 327_680);
	assert.equal(c.MAX_JSON_DEPTH, 16);
	assert.equal(c.MAX_REQUEST_JSON_DEPTH, 18);

	assert.equal(
		isValidFreshValueToken("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"),
		true,
	);
	assert.equal(isValidFreshValueToken("AAECAwQFBgcICQoLDA0ODw"), true);
	assert.equal(isValidFreshValueToken("AAECAwQFBgcICQoLDA0ODx"), false);
	assert.equal(isValidFreshValueToken("AAECAwQFBgcICQoLDA0ODw=="), false);
	assert.equal(isValidFreshValueToken("too-short"), false);
});

test("identity-evidence-request/v0 examples and derivation vectors", () => {
	const vectors = JSON.parse(
		fs.readFileSync(path.join(REQUEST_CORPUS_DIR, "vectors.json"), "utf8"),
	) as {
		derivation_vectors: {
			public_key_digest: {
				representation_profile_id: string;
				canonical_pubkey_hex: string;
				expected_digest: string;
				forbidden_bare_sha256: string;
			};
			present_request_transcript: {
				request_example: string;
				expected_request_digest: string;
				expected_transcript_jcs: string;
				expected_transcript_digest: string;
			};
		};
	};

	for (const exName of [
		"declared-host-not-possible-key.json",
		"observed-host-deferred-key.json",
		"observed-host-present-key-shape.json",
	]) {
		const raw = fs.readFileSync(
			path.join(REQUEST_CORPUS_DIR, "examples", exName),
		);
		const wire = admitRequestBytes(raw);
		validateRequestShape(wire.value as Record<string, unknown>);
		assert.ok(wire.digest.startsWith("sha256:"));
	}

	const pkVec = vectors.derivation_vectors.public_key_digest;
	const gotPk = computePublicKeyDigest(
		pkVec.representation_profile_id,
		Uint8Array.from(Buffer.from(pkVec.canonical_pubkey_hex, "hex")),
	);
	assert.equal(gotPk, pkVec.expected_digest);
	assert.notEqual(gotPk, pkVec.forbidden_bare_sha256);

	const trVec = vectors.derivation_vectors.present_request_transcript;
	const presentReq = JSON.parse(
		fs.readFileSync(
			path.join(REQUEST_CORPUS_DIR, trVec.request_example),
			"utf8",
		),
	) as Record<string, unknown>;
	assert.equal(computeRequestDigest(presentReq), trVec.expected_request_digest);
	const transcript = buildPossessionProofTranscript(presentReq);
	assert.equal(
		Buffer.from(transcript.canonicalBytes).toString("utf8"),
		trVec.expected_transcript_jcs,
	);
	assert.equal(transcript.digest, trVec.expected_transcript_digest);
});

test("all 62 Crucible identity-evidence-request/v0 admission vectors", () => {
	const vectors = JSON.parse(
		fs.readFileSync(path.join(REQUEST_CORPUS_DIR, "vectors.json"), "utf8"),
	) as {
		admission_vectors: Array<{
			id: string;
			expected: string;
			use_synthetic_selected_profile?: boolean;
			request: Record<string, unknown>;
			context: {
				now: string;
				expected_audience: EvidencePrincipal;
				expected_issuer: EvidencePrincipal;
				issued_fresh_values?: EvidenceRequestAdmissionContext["issued_fresh_values"];
				profile_methods?: Record<string, string>;
				input_reports?: Record<string, unknown>;
				accepted_suites?: EvidenceProfileRef[];
				accepted_key_representations?: EvidenceProfileRef[];
				verifier_state?: string;
				replay_status?: string;
				supplied_pubkey_hex?: string;
				supplied_sig_hex?: string;
			};
		}>;
	};
	assert.equal(vectors.admission_vectors.length, 62);

	for (const tc of vectors.admission_vectors) {
		const c = tc.context;
		let verifier: EvidenceRequestAdmissionContext["verifier"] = null;
		if (c.verifier_state === "ok") {
			verifier = () => "valid";
		} else if (c.verifier_state === "invalid") {
			verifier = () => "invalid";
		} else if (c.verifier_state === "error") {
			verifier = () => "unavailable";
		}

		let replayStore: EvidenceRequestAdmissionContext["replay_store"] = null;
		if (c.replay_status === "claimed") {
			replayStore = () => "claimed";
		} else if (c.replay_status === "duplicate_fresh_value") {
			replayStore = () => "fresh_value_replayed";
		} else if (c.replay_status === "duplicate_request_id") {
			replayStore = () => "request_id_replayed";
		} else if (
			c.replay_status === "unavailable" ||
			c.replay_status === "uncertain"
		) {
			replayStore = () => "unavailable";
		}

		const ctx: EvidenceRequestAdmissionContext = {
			expected_audience: c.expected_audience,
			expected_issuer: c.expected_issuer,
			issued_fresh_values: c.issued_fresh_values ?? [],
			now_utc: c.now,
			profile_methods: c.profile_methods ?? {},
			input_reports: c.input_reports ?? {},
			crypto_profile_status: tc.use_synthetic_selected_profile
				? "selected"
				: "not-selected",
			accepted_suites: c.accepted_suites ?? [],
			accepted_key_representations: c.accepted_key_representations ?? [],
			verifier,
			supplied_public_key: decodeHexOpt(c.supplied_pubkey_hex),
			supplied_signature: decodeHexOpt(c.supplied_sig_hex),
			replay_store: replayStore,
		};

		if (tc.expected === "admit") {
			const receipt = admitIdentityEvidenceRequestValue(tc.request, ctx);
			assert.ok(receipt.envelopeDigest.startsWith("sha256:"), tc.id);
			assert.ok(receipt.requestDigest.startsWith("sha256:"), tc.id);
		} else {
			assert.throws(
				() => admitIdentityEvidenceRequestValue(tc.request, ctx),
				(err: unknown) =>
					err instanceof EvidenceError && err.code === tc.expected,
				tc.id,
			);
		}
	}
});

test("builder, InMemoryReplayStore atomicity, owned callback buffers, and fail-closed exceptions", () => {
	const ex = JSON.parse(
		fs.readFileSync(
			path.join(
				REQUEST_CORPUS_DIR,
				"examples",
				"observed-host-deferred-key.json",
			),
			"utf8",
		),
	) as {
		request_id: string;
		created_at: string;
		audience: EvidencePrincipal;
		fresh_value: {
			value: string;
			issuer: EvidencePrincipal;
			issued_at: string;
			expires_at: string;
		};
		evidence: { report: Record<string, unknown> };
		tool: { name: string; version: string };
	};

	const built = buildIdentityEvidenceRequest({
		request_id: ex.request_id,
		created_at: ex.created_at,
		audience: ex.audience,
		fresh_value: ex.fresh_value,
		report: ex.evidence.report,
		tool: ex.tool,
		session_key_mode: "deferred",
	});

	const store = new InMemoryReplayStore();
	const baseCtx: EvidenceRequestAdmissionContext = {
		expected_audience: ex.audience,
		expected_issuer: ex.fresh_value.issuer,
		issued_fresh_values: [
			{ fresh_value: ex.fresh_value, audience: ex.audience },
		],
		now_utc: "2026-11-30T12:00:15Z",
		profile_methods: {
			"urn:3leaps:identity-evidence:host-identifier:v0@sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076":
				"os-observation",
		},
		crypto_profile_status: "not-selected",
		replay_store: store,
	};

	// Failed admission must not consume replay keys.
	assert.throws(
		() =>
			admitIdentityEvidenceRequest(built.canonicalBytes, {
				...baseCtx,
				expected_audience: {
					namespace: "example.test/issuers",
					value: "other",
				},
			}),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "request-audience-mismatch",
	);

	// First valid admission succeeds; second replays.
	const admitted = admitIdentityEvidenceRequest(built.canonicalBytes, baseCtx);
	assert.equal(admitted.envelopeDigest, built.digest);
	assert.equal(admitted.sessionKeyMode, "deferred");
	assert.throws(
		() => admitIdentityEvidenceRequest(built.canonicalBytes, baseCtx),
		(err: unknown) =>
			err instanceof EvidenceError &&
			err.code === "request-fresh-value-replayed",
	);

	// Throwing custom replay callback fails closed.
	assert.throws(
		() =>
			admitIdentityEvidenceRequest(built.canonicalBytes, {
				...baseCtx,
				replay_store: (): EvidenceReplayClaimOutcome => {
					throw new Error("boom");
				},
			}),
		(err: unknown) =>
			err instanceof EvidenceError &&
			err.code === "request-replay-store-unavailable",
	);

	// Verifier receives owned copies (mutating callback buffers cannot mutate caller inputs)
	// and throwing verifier fails closed.
	const vectors = JSON.parse(
		fs.readFileSync(path.join(REQUEST_CORPUS_DIR, "vectors.json"), "utf8"),
	) as { admission_vectors: Array<Record<string, unknown>> };
	const presentVec = vectors.admission_vectors.find(
		(v) => v.id === "admit-present-key-suite-enabled",
	) as {
		request: Record<string, unknown>;
		context: {
			now: string;
			expected_audience: EvidencePrincipal;
			expected_issuer: EvidencePrincipal;
			issued_fresh_values: EvidenceRequestAdmissionContext["issued_fresh_values"];
			profile_methods: Record<string, string>;
			accepted_suites: EvidenceProfileRef[];
			accepted_key_representations: EvidenceProfileRef[];
			supplied_pubkey_hex: string;
			supplied_sig_hex: string;
		};
	};
	const pc = presentVec.context;
	const callerPk = Uint8Array.from(Buffer.from(pc.supplied_pubkey_hex, "hex"));
	const callerSig = Uint8Array.from(Buffer.from(pc.supplied_sig_hex, "hex"));
	const callerPkBefore = Buffer.from(callerPk).toString("hex");
	const callerSigBefore = Buffer.from(callerSig).toString("hex");

	let sawOwnedBytes = false;
	const admittedPresent = admitIdentityEvidenceRequestValue(
		presentVec.request,
		{
			expected_audience: pc.expected_audience,
			expected_issuer: pc.expected_issuer,
			issued_fresh_values: pc.issued_fresh_values,
			now_utc: pc.now,
			profile_methods: pc.profile_methods,
			crypto_profile_status: "selected",
			accepted_suites: pc.accepted_suites,
			accepted_key_representations: pc.accepted_key_representations,
			supplied_public_key: callerPk,
			supplied_signature: callerSig,
			verifier: (suite, keyRep, pk, transcript, sig) => {
				assert.ok(suite.id.length > 0);
				assert.ok(keyRep.id.length > 0);
				assert.ok(transcript.length > 0);
				pk.fill(0xff);
				sig.fill(0xff);
				sawOwnedBytes = true;
				return "valid";
			},
			replay_store: new InMemoryReplayStore(),
		},
	);
	assert.equal(admittedPresent.sessionKeyMode, "present");
	assert.equal(sawOwnedBytes, true);
	assert.equal(Buffer.from(callerPk).toString("hex"), callerPkBefore);
	assert.equal(Buffer.from(callerSig).toString("hex"), callerSigBefore);

	assert.throws(
		() =>
			admitIdentityEvidenceRequestValue(presentVec.request, {
				expected_audience: pc.expected_audience,
				expected_issuer: pc.expected_issuer,
				issued_fresh_values: pc.issued_fresh_values,
				now_utc: pc.now,
				profile_methods: pc.profile_methods,
				crypto_profile_status: "selected",
				accepted_suites: pc.accepted_suites,
				accepted_key_representations: pc.accepted_key_representations,
				supplied_public_key: callerPk,
				supplied_signature: callerSig,
				verifier: (): EvidenceSignatureVerifyOutcome => {
					throw new Error("verifier exploded");
				},
				replay_store: new InMemoryReplayStore(),
			}),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "proof-verifier-unavailable",
	);
});

test("wire boundaries and large HTML-character request parity", () => {
	const c = evidenceConstants();
	assert.throws(
		() => admitRequestBytes(Uint8Array.from([0xff, 0xfe])),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "request-wire-invalid",
	);
	assert.throws(
		() => admitRequestBytes(new Uint8Array(c.MAX_REQUEST_BYTES + 1).fill(0x20)),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "request-wire-invalid",
	);

	// Lone surrogates in strings must be refused, never rewritten to U+FFFD.
	const rawExStr = fs.readFileSync(
		path.join(
			REQUEST_CORPUS_DIR,
			"examples",
			"observed-host-deferred-key.json",
		),
		"utf8",
	);
	const loneSurrogateReq = rawExStr.replace(
		"req-observed-deferred-001",
		"req-observed-deferred-001\uD800",
	);
	assert.throws(
		() => admitRequestBytes(loneSurrogateReq),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "request-wire-invalid",
	);
	assert.throws(
		() => admitReportBytes('{"report_id":"bad\uD800"}'),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "lone_surrogate",
	);

	// Value APIs reject raw JSON strings (preventing duplicate-key or 320 KiB cap bypass).
	const dupStr = `${rawExStr.trimEnd().slice(0, -1)},"request_id":"dup"}`;
	assert.throws(
		() => admitRequestBytes(dupStr),
		(err: unknown) =>
			err instanceof EvidenceError && err.code === "request-wire-invalid",
	);
	assert.throws(
		() => validateRequestShape(dupStr as unknown as Record<string, unknown>),
		TypeError,
	);
	assert.throws(
		() => computeRequestDigest(dupStr as unknown as Record<string, unknown>),
		TypeError,
	);
	assert.throws(
		() =>
			buildPossessionProofTranscript(
				dupStr as unknown as Record<string, unknown>,
			),
		TypeError,
	);
	assert.throws(
		() =>
			admitIdentityEvidenceRequestValue(
				dupStr as unknown as Record<string, unknown>,
				{
					expected_audience: {
						namespace: "example.test/issuers",
						value: "issuer-alpha",
					},
					expected_issuer: {
						namespace: "example.test/issuers",
						value: "issuer-alpha",
					},
					now_utc: "2026-11-30T12:00:15Z",
					replay_store: new InMemoryReplayStore(),
				},
			),
		TypeError,
	);

	const ex = JSON.parse(
		fs.readFileSync(
			path.join(
				REQUEST_CORPUS_DIR,
				"examples",
				"observed-host-deferred-key.json",
			),
			"utf8",
		),
	) as {
		request_id: string;
		created_at: string;
		audience: EvidencePrincipal;
		fresh_value: {
			value: string;
			issuer: EvidencePrincipal;
			issued_at: string;
			expires_at: string;
		};
		evidence: {
			report: Record<string, unknown> & {
				evidence: Array<Record<string, unknown>>;
			};
		};
		tool: { name: string; version: string };
	};

	const label = "collector<a&b>".repeat(36);
	const baseEv = ex.evidence.report.evidence[0];
	const report = structuredClone(ex.evidence.report);
	report.evidence = Array.from({ length: 166 }, (_, i) => ({
		...baseEv,
		id: `ev-host-${String(i).padStart(4, "0")}`,
		source: label,
		collector: label,
	}));

	const built = buildIdentityEvidenceRequest({
		request_id: ex.request_id,
		created_at: ex.created_at,
		audience: ex.audience,
		fresh_value: ex.fresh_value,
		report,
		tool: ex.tool,
		session_key_mode: "deferred",
	});
	assert.ok(built.canonicalBytes.length > 200_000);
	assert.ok(built.canonicalBytes.length <= c.MAX_REQUEST_BYTES);
	const admitted = admitIdentityEvidenceRequest(built.canonicalBytes, {
		expected_audience: ex.audience,
		expected_issuer: ex.fresh_value.issuer,
		issued_fresh_values: [
			{ fresh_value: ex.fresh_value, audience: ex.audience },
		],
		now_utc: "2026-11-30T12:00:15Z",
		profile_methods: {
			"urn:3leaps:identity-evidence:host-identifier:v0@sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076":
				"os-observation",
		},
		crypto_profile_status: "not-selected",
		replay_store: new InMemoryReplayStore(),
	});
	assert.equal(admitted.envelopeDigest, built.digest);

	// Profile IDs containing '@' resolve cleanly via final-'@' splitting.
	const atProfileId = "urn:example.test:host-observation@v0";
	const atProfileRev =
		"sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076";
	const atReport = structuredClone(ex.evidence.report);
	atReport.evidence[0].format_profile = {
		id: atProfileId,
		revision: atProfileRev,
	};
	const atBuilt = buildIdentityEvidenceRequest({
		request_id: "req-at-profile-001",
		created_at: ex.created_at,
		audience: ex.audience,
		fresh_value: ex.fresh_value,
		report: atReport,
		tool: ex.tool,
		session_key_mode: "deferred",
	});
	const atAdmitted = admitIdentityEvidenceRequest(atBuilt.canonicalBytes, {
		expected_audience: ex.audience,
		expected_issuer: ex.fresh_value.issuer,
		issued_fresh_values: [
			{ fresh_value: ex.fresh_value, audience: ex.audience },
		],
		now_utc: "2026-11-30T12:00:15Z",
		profile_methods: {
			[`${atProfileId}@${atProfileRev}`]: "os-observation",
		},
		crypto_profile_status: "not-selected",
		replay_store: new InMemoryReplayStore(),
	});
	assert.equal(atAdmitted.envelopeDigest, atBuilt.digest);
});

test("portable report admission and live OS observation", () => {
	const rawReport = fs.readFileSync(
		path.join(
			EVIDENCE_CORPUS_DIR,
			"examples",
			"observation-only-installation.json",
		),
	);
	const wire = admitReportBytes(rawReport);
	assert.ok(wire.digest.startsWith("sha256:"));
	const validated = admitAndValidateReport(rawReport);
	assert.equal(validated.digest, wire.digest);

	const side = {
		method: "os-observation",
		format_profile: "urn:3leaps:identity-evidence:host-identifier:v0",
		namespace: "example.test/hosts",
		derivation_id: "urn:3leaps:identity-evidence:host-composite:v0",
		derivation_revision:
			"sha256:7639445217f76c2ffa1d0f4a48844279f891240750e2dc61b9b5740304c81076",
		value: `sha256:${"a".repeat(64)}`,
		sources: ["machine-id"],
		stability: "installation",
		clone_behavior: "copyable",
		boot_id: `sha256:${"b".repeat(64)}`,
		status: "observed",
	};
	const noPolicy = compareHostIdentifiers(side, side);
	assert.equal(noPolicy.outcome, "insufficient");
	assert.equal(noPolicy.code, "missing-policy");
	const hostPolicy = {
		allowed_clone_behaviors: ["copyable"],
		require_established_stability: true,
	};
	assert.equal(compareHostIdentifiers(side, side, hostPolicy).outcome, "match");
	assert.equal(
		compareHostIdentifiers(
			side,
			{ ...side, value: `sha256:${"c".repeat(64)}` },
			hostPolicy,
		).outcome,
		"mismatch",
	);

	const host = collectHostIdentifier();
	assert.ok(host.reportDigest.startsWith("sha256:"));
	assert.ok(host.payloadDigest.startsWith("sha256:"));
	assert.equal(host.report.contract, "identity-evidence/v0");
	assert.deepEqual(host.report.assessments, []);

	if (process.platform === "win32") {
		assert.throws(
			() => collectProcessIdentifier(process.pid),
			(err: unknown) => err instanceof EvidenceError,
		);
	} else {
		const overmounted = linuxProcSysKernelIsOvermounted();
		const fixtureHostScope: Record<string, unknown> = {
			identifier_ref: "id-host-local",
			namespace: "urn:3leaps:identity-evidence:host-scope:test-fixture:v0",
			value: "qualification-fixture-host",
			derivation: {
				id: "urn:3leaps:identity-evidence:derivation:caller-supplied-host-scope:v0",
				revision: `sha256:${"0".repeat(64)}`,
			},
			stability: "boot",
			clone_behavior: "regenerated",
		};
		let hostScope: Record<string, unknown>;
		if (host.composite === null) {
			if (process.platform === "linux") {
				// Minimal Linux containers without /etc/machine-id must fail closed on
				// live process-identifier collection, while explicit host_scope observation
				// remains supported.
				assert.throws(
					() => collectProcessIdentifier(process.pid),
					(err: unknown) =>
						err instanceof EvidenceError &&
						err.code === "contract-violation" &&
						err.message.includes("host-scope-unavailable"),
				);
				hostScope = fixtureHostScope;
			} else {
				assert.fail(
					"expected established host composite on non-Linux Unix host",
				);
			}
		} else if (overmounted) {
			// Unprivileged OCI containers that have /etc/machine-id (e.g. manylinux2014)
			// establish host.composite but bind-mount /proc/sys over /proc, so live
			// process-identifier collection must fail closed on procfs confinement.
			assert.throws(
				() => collectProcessIdentifier(process.pid),
				(err: unknown) =>
					err instanceof EvidenceError &&
					err.code === "observation-failed" &&
					err.message.includes("procfs-confinement-violation"),
			);
			hostScope = fixtureHostScope;
		} else {
			const proc = collectProcessIdentifier(process.pid);
			assert.ok(proc.reportDigest.startsWith("sha256:"));
			assert.equal(proc.uuidV8.length, 36);
			hostScope = proc.hostScope;
		}
		if (overmounted) {
			// Unprivileged OCI containers bind-mount /proc/sys over /proc, which must
			// refuse closed under Class B openat2(RESOLVE_NO_XDEV) confinement.
			assert.throws(
				() => observeProcess(process.pid, hostScope),
				(err: unknown) =>
					err instanceof EvidenceError &&
					err.code === "procfs-confinement-violation",
			);
		} else {
			const obs = observeProcess(process.pid, hostScope);
			const rep = buildObservationReport(obs);
			assert.ok(rep.digest.startsWith("sha256:"));
			assert.equal(
				(rep.value as Record<string, unknown>).contract,
				"identity-evidence/v0",
			);
			const verdict = compareNativeObservations(obs, obs, {
				baseline_host_scope_trusted: true,
				candidate_host_scope_trusted: true,
				require_live: true,
				required_context_facts: [],
				detect_observed_context_drift: false,
			});
			assert.equal(verdict, "match");
		}
	}
});

function materializeWireCase(wireCase: Record<string, unknown>): Uint8Array {
	const kind = wireCase.kind;
	if (kind === "raw") {
		return Uint8Array.from(Buffer.from(String(wireCase.raw), "utf8"));
	}
	if (kind === "hex") {
		return Uint8Array.from(Buffer.from(String(wireCase.hex), "hex"));
	}
	if (kind === "padded-object") {
		const total = Number(wireCase.bytes);
		const buf = Buffer.alloc(total, 0x20);
		buf[0] = 0x7b;
		buf[total - 1] = 0x7d;
		return Uint8Array.from(buf);
	}
	if (kind === "nested-array") {
		const depth = Number(wireCase.depth);
		return Uint8Array.from(
			Buffer.from(`${"[".repeat(depth)}0${"]".repeat(depth)}`, "ascii"),
		);
	}
	if (kind === "number-array") {
		const count = Number(wireCase.count);
		return Uint8Array.from(
			Buffer.from(`[${Array(count).fill("1e20").join(",")}]`, "ascii"),
		);
	}
	throw new Error(`unknown wire case kind: ${String(kind)}`);
}

test("identity-evidence/v0 wire admission vectors (corpus + parity)", () => {
	const wireDoc = JSON.parse(
		fs.readFileSync(
			path.join(EVIDENCE_CORPUS_DIR, "vectors", "wire-admission.json"),
			"utf8",
		),
	) as { cases: Array<Record<string, unknown>> };
	const parity = JSON.parse(fs.readFileSync(PARITY_CASES_PATH, "utf8")) as {
		extra_wire_cases: Array<Record<string, unknown>>;
	};
	const cases = [...wireDoc.cases, ...parity.extra_wire_cases];
	assert.ok(cases.length >= 29);
	for (const c of cases) {
		const id = String(c.id);
		const raw = materializeWireCase(c);
		const expected = String(c.expected);
		if (expected === "accept") {
			const admitted = admitReportBytes(raw);
			assert.ok(admitted.digest.startsWith("sha256:"), `${id}: digest prefix`);
			if (typeof c.canonical === "string") {
				assert.equal(
					Buffer.from(admitted.canonicalBytes).toString("utf8"),
					c.canonical,
					`${id}: canonical bytes`,
				);
			}
		} else {
			assert.throws(
				() => admitReportBytes(raw),
				(err: unknown) => err instanceof EvidenceError && err.code === expected,
				`${id}: expected ${expected}`,
			);
		}
	}
});

test("identity-evidence/v0 examples, shape, semantic, and provenance DAG vectors", () => {
	const examplesDir = path.join(EVIDENCE_CORPUS_DIR, "examples");
	const exampleNames = fs
		.readdirSync(examplesDir)
		.filter((name) => name.endsWith(".json"))
		.sort();
	assert.ok(exampleNames.length >= 14);
	const reportInputs: Record<string, unknown> = {};
	const admittedExamples: Array<{
		name: string;
		raw: Buffer;
		digest: string;
	}> = [];
	for (const name of exampleNames) {
		const raw = fs.readFileSync(path.join(examplesDir, name));
		const admitted = admitReportBytes(raw);
		const reportId = String(
			(admitted.value as Record<string, unknown>).report_id,
		);
		reportInputs[reportId] = admitted.value;
		admittedExamples.push({ name, raw, digest: admitted.digest });
	}
	for (const ex of admittedExamples) {
		const validated = admitAndValidateReport(ex.raw, reportInputs);
		assert.equal(validated.digest, ex.digest, `${ex.name}: digest parity`);
	}

	const parity = JSON.parse(fs.readFileSync(PARITY_CASES_PATH, "utf8")) as {
		report_shape_cases: Array<{
			id: string;
			report: unknown;
			expected: string;
		}>;
		report_semantic_cases: Array<{
			id: string;
			report: unknown;
			inputs?: Record<string, unknown>;
			expected: string;
			skip_shape_assert?: boolean;
		}>;
		provenance_dag_cases: Array<{
			id: string;
			report: unknown;
			inputs?: Record<string, unknown>;
			expected: string;
		}>;
	};

	assert.ok(parity.report_shape_cases.length >= 25);
	for (const c of parity.report_shape_cases) {
		const raw = Buffer.from(JSON.stringify(c.report), "utf8");
		assert.throws(
			() => admitAndValidateReport(raw),
			(err: unknown) => err instanceof EvidenceError && err.code === c.expected,
			`report_shape ${c.id}: expected ${c.expected}`,
		);
	}

	assert.ok(parity.report_semantic_cases.length >= 54);
	for (const c of parity.report_semantic_cases) {
		const raw = Buffer.from(JSON.stringify(c.report), "utf8");
		const inputs = c.inputs ?? {};
		if (c.skip_shape_assert) {
			assert.throws(
				() => admitAndValidateReport(raw, inputs),
				(err: unknown) => err instanceof EvidenceError,
				`report_semantic ${c.id}: expected refusal`,
			);
		} else if (c.expected === "accept") {
			const admitted = admitAndValidateReport(raw, inputs);
			assert.ok(
				admitted.digest.startsWith("sha256:"),
				`report_semantic ${c.id}: digest`,
			);
		} else {
			assert.throws(
				() => admitAndValidateReport(raw, inputs),
				(err: unknown) =>
					err instanceof EvidenceError && err.code === c.expected,
				`report_semantic ${c.id}: expected ${c.expected}`,
			);
		}
	}

	assert.ok(parity.provenance_dag_cases.length >= 3);
	for (const c of parity.provenance_dag_cases) {
		const raw = Buffer.from(JSON.stringify(c.report), "utf8");
		const inputs = c.inputs ?? {};
		if (c.expected === "accept") {
			const admitted = admitAndValidateReport(raw, inputs);
			assert.ok(
				admitted.digest.startsWith("sha256:"),
				`provenance_dag ${c.id}: digest`,
			);
		} else if (c.id === "cycle-reject") {
			// A synthetic SHA-256 cycle cannot have self-consistent digests; full
			// admitAndValidateReport checks digest binding before DAG traversal.
			assert.throws(
				() => admitAndValidateReport(raw, inputs),
				(err: unknown) =>
					err instanceof EvidenceError &&
					err.code === "input-report-digest-mismatch",
				`provenance_dag ${c.id}: expected input-report-digest-mismatch`,
			);
		} else {
			assert.throws(
				() => admitAndValidateReport(raw, inputs),
				(err: unknown) =>
					err instanceof EvidenceError && err.code === c.expected,
				`provenance_dag ${c.id}: expected ${c.expected}`,
			);
		}
	}
});

test("identity-evidence/v0 host-identifier comparison vectors", () => {
	const doc = JSON.parse(
		fs.readFileSync(
			path.join(
				EVIDENCE_CORPUS_DIR,
				"profiles",
				"host-identifier",
				"comparison-cases.json",
			),
			"utf8",
		),
	) as {
		cases: Array<{
			id: string;
			baseline: Record<string, unknown>;
			candidate: Record<string, unknown>;
			policy: Record<string, unknown>;
			expected_outcome: string;
			expected_code: string;
		}>;
	};
	assert.ok(doc.cases.length >= 11);
	for (const c of doc.cases) {
		const verdict = compareHostIdentifiers(c.baseline, c.candidate, c.policy);
		assert.equal(verdict.outcome, c.expected_outcome, `${c.id}: outcome`);
		assert.equal(verdict.code, c.expected_code, `${c.id}: code`);
	}
});

test("identity-evidence/v0 native-process-observation comparison vectors", () => {
	const parity = JSON.parse(fs.readFileSync(PARITY_CASES_PATH, "utf8")) as {
		observation_compare_cases: Array<{
			id: string;
			baseline: Record<string, unknown>;
			candidate: Record<string, unknown>;
			policy: Record<string, unknown> | null;
			expected: string;
		}>;
	};
	assert.ok(parity.observation_compare_cases.length >= 58);
	for (const c of parity.observation_compare_cases) {
		if (c.policy === null) {
			assert.throws(
				() =>
					compareNativeObservations(
						c.baseline,
						c.candidate,
						c.policy as unknown as Record<string, unknown>,
					),
				TypeError,
				`${c.id}: null policy must fail closed with TypeError`,
			);
		} else {
			const verdict = compareNativeObservations(
				c.baseline,
				c.candidate,
				c.policy,
			);
			assert.equal(verdict, c.expected, `${c.id}: verdict`);
		}
	}
});

function linuxProcSysKernelIsOvermounted(): boolean {
	if (process.platform !== "linux") {
		return false;
	}
	const overmounted = new Set([
		"/proc/sys",
		"/proc/sys/kernel",
		"/proc/sys/kernel/random",
		"/proc/sys/kernel/random/boot_id",
		"/proc/sys/kernel/overflowuid",
		"/proc/sys/kernel/overflowgid",
	]);
	try {
		const mountinfo = fs.readFileSync("/proc/self/mountinfo", "utf8");
		for (const line of mountinfo.split(/\r?\n/)) {
			const fields = line.trim().split(/\s+/);
			if (fields.length > 4 && overmounted.has(fields[4])) {
				return true;
			}
		}
	} catch {
		return false;
	}
	return false;
}
