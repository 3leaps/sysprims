// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import {
	SignalManager,
	SignalManagerError,
	SignalManagerReducer,
	signalManagerDoubleTapDefaults,
} from "../src";
import type { SignalManagerDiagnostic, SignalManagerEvent } from "../src";

const REPO_ROOT = path.resolve(__dirname, "../../../../..");
const VECTORS_PATH = path.join(
	REPO_ROOT,
	"testdata",
	"conformance",
	"signal-manager",
	"reducer.vectors.json",
);

interface VectorStep {
	event: SignalManagerEvent;
	effects?: unknown[];
	error?: string;
}

interface ReducerVector {
	id: string;
	policy: {
		subscriptions?: string[];
		double_tap?: { window_ms: number; exit_code: number } | null;
		grace_ms?: { int?: number | null; term?: number | null };
	};
	steps: VectorStep[];
	final_phase: string;
}

test("SignalManagerReducer: replays all shared reducer.vectors.json vectors", () => {
	assert.ok(
		fs.existsSync(VECTORS_PATH),
		`missing shared vectors at ${VECTORS_PATH}`,
	);
	const suite = JSON.parse(fs.readFileSync(VECTORS_PATH, "utf8")) as {
		vectors: ReducerVector[];
	};
	assert.ok(suite.vectors.length > 0);

	for (const vec of suite.vectors) {
		const reducer = new SignalManagerReducer(vec.policy);
		for (let i = 0; i < vec.steps.length; i++) {
			const step = vec.steps[i];
			if (step.error !== undefined) {
				const before = reducer.state();
				assert.throws(
					() => reducer.step(step.event),
					(err: unknown) =>
						err instanceof SignalManagerError && err.reasonCode === step.error,
					`vector=${vec.id} step=${i}`,
				);
				assert.deepEqual(
					reducer.state(),
					before,
					`vector=${vec.id} step=${i} mutated state on error`,
				);
			} else {
				const out = reducer.step(step.event);
				assert.deepEqual(
					out.effects,
					step.effects,
					`vector=${vec.id} step=${i}`,
				);
			}
		}
		assert.equal(
			reducer.state().phase,
			vec.final_phase,
			`vector=${vec.id} final_phase mismatch`,
		);
	}
});

test("SignalManagerReducer: validates policy errors and catalog defaults", () => {
	assert.throws(
		() => new SignalManagerReducer({ subscriptions: [] }),
		(err: unknown) =>
			err instanceof SignalManagerError &&
			err.reasonCode === "empty_subscriptions",
	);
	assert.throws(
		() => new SignalManagerReducer({ subscriptions: ["kill"] }),
		(err: unknown) =>
			err instanceof SignalManagerError &&
			err.reasonCode === "uncatchable_signal",
	);
	assert.throws(
		() => new SignalManagerReducer({ subscriptions: ["nope"] }),
		(err: unknown) =>
			err instanceof SignalManagerError && err.reasonCode === "unknown_signal",
	);
	assert.throws(
		() =>
			new SignalManagerReducer({
				subscriptions: ["term"],
				double_tap: { window_ms: 2000, exit_code: 130 },
			}),
		(err: unknown) =>
			err instanceof SignalManagerError &&
			err.reasonCode === "double_tap_without_int",
	);

	const defaults = signalManagerDoubleTapDefaults();
	assert.equal(defaults.window_ms, 2000);
	assert.equal(defaults.exit_code, 130);
});

test("SignalManager: inert construction, sticky stop, AlreadyActive, and unrelated listener preservation", () => {
	const beforeCount = process.listenerCount("SIGINT");
	const unrelated = () => {};
	process.on("SIGINT", unrelated);

	try {
		const mgr = new SignalManager();
		assert.equal(process.listenerCount("SIGINT"), beforeCount + 1);

		// Sticky stop before start.
		mgr.stop();
		assert.throws(
			() => mgr.start(),
			(err: unknown) =>
				err instanceof SignalManagerError && err.reasonCode === "stopped",
		);
		mgr.close();
		mgr.close();

		// Active conflict + idempotent close + unrelated listener preserved.
		const mgr1 = new SignalManager();
		const mgr2 = new SignalManager();
		try {
			const readiness = mgr1.start();
			assert.ok(readiness.subscribed.includes("int"));
			assert.equal(process.listenerCount("SIGINT"), beforeCount + 2);
			assert.throws(
				() => mgr2.start(),
				(err: unknown) =>
					err instanceof SignalManagerError &&
					err.reasonCode === "already_active",
			);
		} finally {
			mgr1.close();
			mgr1.close();
			mgr2.close();
		}
		assert.equal(process.listenerCount("SIGINT"), beforeCount + 1);
		assert.ok(process.listeners("SIGINT").includes(unrelated));
	} finally {
		process.off("SIGINT", unrelated);
	}
});

function withTimeout<T>(
	promise: Promise<T>,
	ms: number,
	label: string,
): Promise<T> {
	return new Promise<T>((resolve, reject) => {
		const timer = setTimeout(() => {
			reject(new Error(`timed out after ${ms}ms waiting for ${label}`));
		}, ms);
		promise.then(
			(val) => {
				clearTimeout(timer);
				resolve(val);
			},
			(err) => {
				clearTimeout(timer);
				reject(err);
			},
		);
	});
}

test("SignalManager: real Unix signal delivery, reload, double-tap, and grace expiry", async () => {
	if (process.platform === "win32") {
		return;
	}

	// 1) Real SIGUSR2 + SIGHUP reload delivery, preserving unrelated listener.
	// (Note: Node.js reserves SIGUSR1 for the V8 inspector.)
	const delivered: string[] = [];
	let reloaded = false;
	const mgr = new SignalManager({
		subscriptions: ["int", "term", "hup", "usr2"],
	});
	const gotUsr2 = new Promise<void>((resolve) => {
		mgr.on("usr2", (sig) => {
			delivered.push(sig);
			resolve();
		});
	});
	const gotHup = new Promise<void>((resolve) => {
		mgr.onReload(() => {
			reloaded = true;
			resolve();
		});
	});
	try {
		mgr.start();
		process.kill(process.pid, "SIGUSR2");
		await withTimeout(gotUsr2, 3000, "SIGUSR2 delivery");
		assert.deepEqual(delivered, ["usr2"]);

		process.kill(process.pid, "SIGHUP");
		await withTimeout(gotHup, 3000, "SIGHUP reload");
		assert.equal(reloaded, true);
	} finally {
		mgr.close();
	}

	// 2) Double-tap during an async shutdown hook triggers force_exit_requested.
	let releaseHook!: () => void;
	const hookHold = new Promise<void>((resolve) => {
		releaseHook = resolve;
	});
	let markHookStarted!: () => void;
	const hookStarted = new Promise<void>((resolve) => {
		markHookStarted = resolve;
	});
	const exitCodes: number[] = [];

	const mgr2 = new SignalManager({
		subscriptions: ["int", "term"],
		double_tap: { window_ms: 5000, exit_code: 130 },
	});
	mgr2.onShutdown(async () => {
		markHookStarted();
		await hookHold;
	});
	mgr2.setExitAdapter((code) => {
		exitCodes.push(code);
	});
	try {
		mgr2.start();
		process.kill(process.pid, "SIGINT");
		await withTimeout(hookStarted, 3000, "SIGINT shutdown hook");
		process.kill(process.pid, "SIGINT");
		await withTimeout(mgr2.wait(), 3000, "double-tap wait");
		assert.deepEqual(exitCodes, [130]);
	} finally {
		releaseHook();
		mgr2.close();
	}

	// 3) Grace expiry during an async shutdown hook triggers force_exit_requested.
	let releaseHook2!: () => void;
	const hookHold2 = new Promise<void>((resolve) => {
		releaseHook2 = resolve;
	});
	let markHookStarted2!: () => void;
	const hookStarted2 = new Promise<void>((resolve) => {
		markHookStarted2 = resolve;
	});
	const diagnostics: SignalManagerDiagnostic[] = [];

	const mgr3 = new SignalManager({
		subscriptions: ["int", "term"],
		grace_ms: { term: 80 },
	});
	mgr3.onShutdown(async () => {
		markHookStarted2();
		await hookHold2;
	});
	mgr3.onDiagnostic((d) => {
		diagnostics.push(d);
	});
	try {
		mgr3.start();
		process.kill(process.pid, "SIGTERM");
		await withTimeout(hookStarted2, 3000, "SIGTERM shutdown hook");
		await withTimeout(mgr3.wait(), 3000, "grace expiry wait");
		assert.ok(
			diagnostics.some(
				(d) =>
					d.kind === "force_exit_requested" &&
					d.code === 143 &&
					d.reason === "grace_expired",
			),
			`expected grace_expired diagnostic, got ${JSON.stringify(diagnostics)}`,
		);
	} finally {
		releaseHook2();
		mgr3.close();
	}
});

test("SignalManager: rejects worker-thread start while reducer remains usable in workers", async () => {
	const indexPath = path.resolve(__dirname, "../src/index.js");
	const script = `
		const { parentPort } = require("node:worker_threads");
		const { SignalManager, SignalManagerError, SignalManagerReducer } = require(${JSON.stringify(indexPath)});
		const reducer = new SignalManagerReducer();
		const step = reducer.step({ type: "signal", id: "term", now_ms: 0 });
		let errorCode = null;
		try {
			const mgr = new SignalManager();
			mgr.start();
		} catch (err) {
			errorCode = err instanceof SignalManagerError ? err.reasonCode : String(err);
		}
		parentPort.postMessage({ phase: step.state.phase, errorCode });
	`;
	const result = await new Promise<{ phase: string; errorCode: string | null }>(
		(resolve, reject) => {
			const worker = new Worker(script, { eval: true });
			worker.once("message", resolve);
			worker.once("error", reject);
		},
	);
	assert.equal(result.phase, "shutting_down");
	assert.equal(result.errorCode, "main_thread_required");
});

test("SignalManager: rejects unsubscribed signal handlers, supports Symbol.dispose, and awaits async deliver handlers when no shutdown hooks exist", async () => {
	// 1) Rejects unsubscribed signals with not_subscribed.
	const mgrUnsub = new SignalManager({ subscriptions: ["term"] });
	assert.throws(
		() => mgrUnsub.on("int", () => {}),
		(err: unknown) =>
			err instanceof SignalManagerError && err.reasonCode === "not_subscribed",
	);
	assert.throws(
		() => mgrUnsub.on("nope", () => {}),
		(err: unknown) =>
			err instanceof SignalManagerError && err.reasonCode === "not_subscribed",
	);

	// 2) Symbol.dispose closes and detaches listeners cleanly.
	const beforeCount = process.listenerCount("SIGINT");
	const mgrDispose = new SignalManager({ subscriptions: ["int", "term"] });
	mgrDispose.start();
	assert.equal(process.listenerCount("SIGINT"), beforeCount + 1);
	mgrDispose[Symbol.dispose]();
	assert.equal(process.listenerCount("SIGINT"), beforeCount);
	assert.throws(
		() => mgrDispose.start(),
		(err: unknown) =>
			err instanceof SignalManagerError && err.reasonCode === "stopped",
	);

	if (process.platform === "win32") {
		return;
	}

	// 3) Async on("term") handler without onShutdown hooks completes before wait() resolves.
	const events: string[] = [];
	const mgrAsync = new SignalManager({ subscriptions: ["term"] });
	mgrAsync.on("term", async (sig) => {
		events.push(`deliver_start:${sig}`);
		await new Promise<void>((resolve) => setTimeout(resolve, 40));
		events.push(`deliver_done:${sig}`);
	});
	try {
		mgrAsync.start();
		process.kill(process.pid, "SIGTERM");
		await withTimeout(mgrAsync.wait(), 3000, "async deliver before shutdown");
		events.push("wait_resolved");
		assert.deepEqual(events, [
			"deliver_start:term",
			"deliver_done:term",
			"wait_resolved",
		]);
		assert.equal(mgrAsync.state().phase, "stopped");
	} finally {
		mgrAsync.close();
	}
});
